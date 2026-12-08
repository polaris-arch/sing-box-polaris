package tor

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	binetor "github.com/sagernet/sing-box/common/binetor"
	"github.com/sagernet/sing-box/common/proxybridge"
	"github.com/sagernet/sing-box/log"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"

	"github.com/cretz/bine/process"
)

type torResourceDirectoryManager struct{ filemanager.Manager }

func (m torResourceDirectoryManager) ConfigurationDirectoryPath(path string) string {
	return m.BasePath(path)
}

func TestTorExternalProcessRetainsResourceDirectory(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows helper resource-directory contract")
	}
	directory := t.TempDir()
	ctx := filemanager.WithDefault(context.Background(), directory, "", 0, 0)
	plain := &Outbound{startConf: &binetor.StartConf{ExePath: "cmd.exe"}}
	if err := plain.initRuntime(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = plain.runtimeCleanup() })
	command, err := plain.processOwner.creator.(process.CmdCreatorFunc)(ctx)
	if err != nil || command.Dir != "" {
		t.Fatalf("ordinary file manager changed process cwd: %v, %v", command, err)
	}
	ctx = service.ContextWith[filemanager.Manager](ctx, torResourceDirectoryManager{service.FromContext[filemanager.Manager](ctx)})
	for _, executable := range []string{`.\tor.exe`, "cmd.exe"} {
		t.Run(executable, func(t *testing.T) {
			outbound := &Outbound{startConf: &binetor.StartConf{ExePath: executable}}
			if err := outbound.initRuntime(ctx); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = outbound.runtimeCleanup() })
			factory := outbound.processOwner.creator.(process.CmdCreatorFunc)
			command, err := factory(ctx, "--GeoIPFile", "relative-geoip")
			if err != nil {
				t.Fatal(err)
			}
			if command.Dir != directory || len(command.Args) != 3 || command.Args[2] != "relative-geoip" {
				t.Fatalf("command dir=%q args=%q", command.Dir, command.Args)
			}
			expected := filepath.Join(directory, "tor.exe")
			if executable == "cmd.exe" {
				expected, err = exec.LookPath(executable)
				if err != nil {
					t.Fatal(err)
				}
			}
			if command.Path != expected {
				t.Fatalf("executable = %q; want %q", command.Path, expected)
			}
		})
	}
}

type torTestProcess struct {
	entered, proceed chan struct{}
	waits            atomic.Int32
	panicWait        bool
}

func (*torTestProcess) Start() error { return nil }
func (p *torTestProcess) Wait() error {
	p.waits.Add(1)
	close(p.entered)
	<-p.proceed
	if p.panicWait {
		panic("native wait")
	}
	return errors.New("exit status after cancellation")
}

func (*torTestProcess) EmbeddedControlConn() (net.Conn, error) {
	return nil, process.ErrControlConnUnsupported
}

type torTestCreator struct{ process *torTestProcess }

func (c torTestCreator) New(context.Context, ...string) (process.Process, error) {
	return c.process, nil
}

func TestTorOwnerJoinsSingleActualWait(t *testing.T) {
	for _, panicWait := range []bool{false, true} {
		raw := &torTestProcess{entered: make(chan struct{}), proceed: make(chan struct{}), panicWait: panicWait}
		owner := &runtimeProcessCreator{creator: torTestCreator{raw}}
		p, err := owner.New(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Start(); err != nil {
			t.Fatal(err)
		}
		<-raw.entered
		observer := make(chan error, 1)
		go func() { observer <- p.Wait() }()
		closed := make(chan error, 1)
		go func() { closed <- owner.closeAndWait() }()
		select {
		case <-closed:
			t.Fatal("process completion inferred before actual Wait returned")
		default:
		}
		close(raw.proceed)
		<-observer
		err = <-closed
		if panicWait && err == nil {
			t.Fatal("unknown native completion lost")
		}
		if !panicWait && err != nil {
			t.Fatal("actual observed process exit was mistaken for uncertainty")
		}
		if raw.waits.Load() != 1 {
			t.Fatal("multiple actual process Wait calls")
		}
	}
}

// A Tor stand-in that holds the data directory lock from Start until its
// process context is cancelled and serves the control protocol meanwhile.
type torControlCreator struct {
	lock          *atomic.Bool
	failStart     bool
	failBootstrap bool
}

type torControlProcess struct {
	creator torControlCreator
	ctx     context.Context
	client  net.Conn
	server  net.Conn
}

func (c torControlCreator) New(ctx context.Context, _ ...string) (process.Process, error) {
	client, server := net.Pipe()
	return &torControlProcess{creator: c, ctx: ctx, client: client, server: server}, nil
}

func (p *torControlProcess) EmbeddedControlConn() (net.Conn, error) { return p.client, nil }

func (p *torControlProcess) Start() error {
	if p.creator.failStart || !p.creator.lock.CompareAndSwap(false, true) {
		return errors.New("could not acquire lock on data directory")
	}
	go p.serve()
	return nil
}

func (p *torControlProcess) Wait() error {
	<-p.ctx.Done()
	_ = p.server.Close()
	p.creator.lock.Store(false)
	return errors.New("signal: killed")
}

func (p *torControlProcess) serve() {
	phase := "NOTICE BOOTSTRAP PROGRESS=100 TAG=done"
	if p.creator.failBootstrap {
		phase = "WARN BOOTSTRAP PROGRESS=5 ERR"
	}
	reader := bufio.NewReader(p.server)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		reply := "250 OK\r\n"
		switch {
		case strings.HasPrefix(line, "PROTOCOLINFO"):
			reply = "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=NULL\r\n250-VERSION Tor=\"0.4.8.0\"\r\n250 OK\r\n"
		case strings.HasPrefix(line, "GETCONF DisableNetwork"):
			reply = "250 DisableNetwork=1\r\n"
		case strings.HasPrefix(line, "GETINFO status/bootstrap-phase"):
			reply = "250-status/bootstrap-phase=" + phase + "\r\n250 OK\r\n"
		case strings.HasPrefix(line, "GETINFO net/listeners/socks"):
			reply = "250-net/listeners/socks=\"127.0.0.1:9050\"\r\n250 OK\r\n"
		}
		if _, err = io.WriteString(p.server, reply); err != nil {
			return
		}
	}
}

func startTorHandoffOutbound(t *testing.T, dataDir string, creator torControlCreator) (*Outbound, error) {
	t.Helper()
	ctx := context.Background()
	instance := &Outbound{logger: log.NewNOPFactory().Logger(), startConf: &binetor.StartConf{DataDir: dataDir, ProcessCreator: creator, UseEmbeddedControlConn: true}}
	if err := instance.initRuntime(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.runtimeCleanup() })
	proxy, err := proxybridge.NewWithRuntimeContinuation(instance.ctx, instance.logger, "proxy", N.SystemDialer, instance.admitRuntime)
	if err == nil {
		instance.proxy = proxy
		err = proxy.Start()
	}
	if err != nil {
		t.Fatal(err)
	}
	return instance, instance.start(nil)
}

func TestTorSerialReplacement(t *testing.T) {
	ctx := context.Background()
	for _, test := range []struct {
		name string
		next torControlCreator
	}{
		{"replaced", torControlCreator{}},
		{"start failure restores", torControlCreator{failStart: true}},
		{"bootstrap failure restores", torControlCreator{failBootstrap: true}},
	} {
		t.Run(test.name, func(t *testing.T) {
			dataDir := t.TempDir()
			lock := new(atomic.Bool)
			previous, err := startTorHandoffOutbound(t, dataDir, torControlCreator{lock: lock})
			if err == nil {
				err = previous.RuntimeWaitBootstrap(ctx)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = previous.RuntimeSuspendProcess(); err != nil {
				t.Fatal(err)
			}
			if lock.Load() {
				t.Fatal("suspended process still owns the data directory")
			}
			test.next.lock = lock
			// Graph startup continues past a start failure; readiness reports it.
			next, _ := startTorHandoffOutbound(t, dataDir, test.next)
			waitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			err = next.RuntimeWaitBootstrap(waitCtx)
			cancel()
			if errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("replacement readiness never completed")
			}
			if test.next == (torControlCreator{lock: lock}) {
				if err != nil {
					t.Fatal("replacement did not take over the released data directory: ", err)
				}
				return
			}
			if err == nil {
				t.Fatal("failed replacement was accepted")
			}
			if err = next.RuntimeCloseAndWait(); err != nil {
				t.Fatal(err)
			}
			if err = previous.RuntimeRestoreProcess(); err == nil {
				err = previous.RuntimeWaitBootstrap(ctx)
			}
			if err != nil || !lock.Load() || previous.ready.Load().client == nil {
				t.Fatal("original process was not restored: ", err)
			}
		})
	}
}
