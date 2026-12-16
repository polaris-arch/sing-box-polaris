package http2client

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing/common/pipe"
)

type runtimeCloseBarrier struct {
	entered, finish chan struct{}
	once            sync.Once
	calls           atomic.Int32
	err             error
}

func (b *runtimeCloseBarrier) Read([]byte) (int, error)    { return 0, io.EOF }
func (b *runtimeCloseBarrier) Write(p []byte) (int, error) { return len(p), nil }
func (b *runtimeCloseBarrier) Close() error {
	b.calls.Add(1)
	b.once.Do(func() { close(b.entered) })
	<-b.finish
	return b.err
}

type streamCloseBarrier struct {
	net.Conn
	barrier *runtimeCloseBarrier
}

func (c streamCloseBarrier) Close() error {
	return errors.Join(c.Conn.Close(), c.barrier.Close())
}

func TestStreamCloseJoinsSetupAndBodyClose(t *testing.T) {
	writer := &runtimeCloseBarrier{entered: make(chan struct{}), finish: make(chan struct{})}
	close(writer.finish)
	bodyCloseErr := errors.New("response body close failed")
	body := &runtimeCloseBarrier{entered: make(chan struct{}), finish: make(chan struct{}), err: bodyCloseErr}
	request, writePipe := pipe.Pipe()
	conn := &StreamConn{
		writer:      streamCloseBarrier{Conn: writePipe, barrier: writer},
		requestBody: request,
		created:     make(chan struct{}),
		cancel:      func() {},
		onClose:     func() {},
	}
	t.Cleanup(func() { _ = writePipe.Close() })
	closed := make(chan error, 1)
	go func() { closed <- conn.Close() }()
	<-writer.entered
	select {
	case <-closed:
		t.Fatal("close escaped before response publication")
	default:
	}
	conn.setup(body, nil)
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("late response became readable: %v", err)
	}
	<-body.entered
	select {
	case <-closed:
		t.Fatal("close escaped before actual body close")
	default:
	}
	close(body.finish)
	if err := <-closed; !errors.Is(err, bodyCloseErr) {
		t.Fatalf("close lost late body failure: %v", err)
	}
	if err := conn.Close(); !errors.Is(err, bodyCloseErr) {
		t.Fatalf("repeated close lost late body failure: %v", err)
	}
	if body.calls.Load() != 1 {
		t.Fatal("body closed more than once")
	}
}

func TestClientCloseJoinsLateDialAndRejectsPublication(t *testing.T) {
	left, right := net.Pipe()
	t.Cleanup(func() { _ = right.Close() })
	entered, canceled, finishDial := make(chan struct{}), make(chan struct{}), make(chan struct{})
	closeStarted, finishClose := make(chan struct{}), make(chan struct{})
	raw := streamCloseBarrier{Conn: left, barrier: &runtimeCloseBarrier{entered: closeStarted, finish: finishClose}}
	client, err := NewTunnelClient(nil, func(ctx context.Context) (net.Conn, bool, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("stream handshake budget did not cover dialing")
		}
		close(entered)
		<-ctx.Done()
		close(canceled)
		<-finishDial
		return raw, false, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	dialed, closed := make(chan error, 1), make(chan error, 1)
	go func() {
		stream, err := client.Open(t.Context(), &http.Request{}, false)
		if stream != nil {
			dialed <- errors.New("late dial published a connection")
			return
		}
		dialed <- err
	}()
	<-entered
	go func() { closed <- client.RuntimeCloseAndWait() }()
	<-canceled
	select {
	case <-closed:
		t.Fatal("close returned before the admitted dial")
	default:
	}
	close(finishDial)
	<-closeStarted
	select {
	case <-closed:
		t.Fatal("close returned before late carrier cleanup")
	default:
	}
	close(finishClose)
	if err := <-dialed; !errors.Is(err, net.ErrClosed) && !errors.Is(err, context.Canceled) {
		t.Fatalf("late dial error: %v", err)
	}
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	if _, _, err := client.Acquire(t.Context()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("acquire after close: %v", err)
	}
}

func TestCanceledDialDoesNotFailClientClose(t *testing.T) {
	left, right := net.Pipe()
	t.Cleanup(func() { _ = right.Close() })
	ctx, cancel := context.WithCancel(t.Context())
	client, err := NewTunnelClient(nil, func(context.Context) (net.Conn, bool, error) {
		cancel()
		return left, false, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = client.Acquire(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled dial error: %v", err)
	}
	if err = client.RuntimeCloseAndWait(); err != nil {
		t.Fatal(err)
	}
	if _, err = left.Write([]byte{0}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("canceled carrier stayed open: %v", err)
	}
}
