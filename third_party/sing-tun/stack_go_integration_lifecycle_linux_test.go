//go:build linux && !android

package tun

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/sys/unix"
)

func TestGoAndroidTunHandoverKeepsTCPFlow(t *testing.T) {
	for _, testCase := range []struct {
		name        string
		failOpen    bool
		failEpoll   bool
		failAttach  bool
		failRestore bool
	}{
		{name: "replacement"},
		{name: "restore_after_epoll_add_failure", failEpoll: true},
		{name: "restore_after_opener_error", failOpen: true},
		{name: "restore_after_attachment_callback_error", failAttach: true},
		{name: "restore_callback_error_is_not_success", failEpoll: true, failRestore: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			oldOwner, oldPeer := newTunHandoverSocketPair(t)
			newOwner, newPeer := newTunHandoverSocketPair(t)
			stack := newTunHandoverStack(t, oldOwner)
			engine := stack.engines[0]
			flow := flowKey{
				protocol:    uint8(header.TCPProtocolNumber),
				source:      netip.MustParseAddrPort("198.18.0.2:32000"),
				destination: netip.MustParseAddrPort("198.18.0.1:443"),
			}
			listener, err := stack.ListenTCP(flow.destination)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { listener.Close() })
			if err = listener.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			clientSeq := uint32(1000)
			writeTunHandoverTCP(t, oldPeer, flow, clientSeq, 0, header.TCPFlagSyn, "")
			synAck := readTunHandoverTCP(t, oldPeer, flow.reversed(), 0)
			if synAck.Flags() != header.TCPFlagSyn|header.TCPFlagAck || synAck.AckNumber() != clientSeq+1 {
				t.Fatalf("SYN-ACK flags=%s ack=%d", synAck.Flags(), synAck.AckNumber())
			}
			clientSeq++
			serverSeq := synAck.SequenceNumber() + 1
			writeTunHandoverTCP(t, oldPeer, flow, clientSeq, serverSeq, header.TCPFlagAck, "")
			conn, err := listener.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { conn.Close() })
			if err = conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			exchange := func(peer *os.File, upload, download string) {
				t.Helper()
				writeTunHandoverTCP(t, peer, flow, clientSeq, serverSeq, header.TCPFlagAck|header.TCPFlagPsh, upload)
				read := make([]byte, len(upload))
				if _, err := io.ReadFull(conn, read); err != nil || string(read) != upload {
					t.Fatalf("read on established connection = %q, %v, want %q", read, err, upload)
				}
				clientSeq += uint32(len(upload))
				if _, err := conn.Write([]byte(download)); err != nil {
					t.Fatal(err)
				}
				segment := readTunHandoverTCP(t, peer, flow.reversed(), len(download))
				if segment.SequenceNumber() != serverSeq || segment.AckNumber() != clientSeq || segment.Flags()&header.TCPFlagAck == 0 || string(segment.Payload()) != download {
					t.Fatalf("reply seq=%d ack=%d flags=%s payload=%q, want seq=%d ack=%d payload=%q", segment.SequenceNumber(), segment.AckNumber(), segment.Flags(), segment.Payload(), serverSeq, clientSeq, download)
				}
				serverSeq += uint32(len(download))
				writeTunHandoverTCP(t, peer, flow, clientSeq, serverSeq, header.TCPFlagAck, "")
			}
			exchange(oldPeer, "old request", "old reply")
			oldClientEnd, oldServerEnd := clientSeq, serverSeq

			var opens []bool
			wantOpens := []bool{false}
			wantRestore := testCase.failOpen || testCase.failEpoll || testCase.failAttach
			if wantRestore {
				wantOpens = append(wantOpens, true)
			}
			firstFD := int(newOwner.Fd())
			if testCase.failEpoll {
				// A regular file can be duplicated, but Linux refuses to register it with epoll.
				file, err := os.CreateTemp(t.TempDir(), "unpollable-tun")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { file.Close() })
				firstFD = int(file.Fd())
			}
			wantAttached := []int{int(newOwner.Fd())}
			if testCase.failAttach {
				candidate, _ := newTunHandoverSocketPair(t)
				firstFD = int(candidate.Fd())
				wantAttached = append([]int{firstFD}, wantAttached...)
			}
			var attached []uint64
			changed, err := stack.HandoverAndroidTun(func(restore bool) (int, error) {
				opens = append(opens, restore)
				if restore {
					return int(newOwner.Fd()), nil
				}
				if testCase.failOpen {
					return -1, unix.EIO
				}
				return firstFD, nil
			}, func(fd int) error {
				var stat unix.Stat_t
				if err := unix.Fstat(fd, &stat); err != nil {
					return err
				}
				attached = append(attached, stat.Ino)
				if testCase.failRestore || (testCase.failAttach && len(attached) == 1) {
					return unix.EIO
				}
				return nil
			})
			if changed == wantRestore || !slices.Equal(opens, wantOpens) {
				t.Fatalf("handover changed=%v err=%v open(restore)=%v", changed, err, opens)
			}
			handoverErr := err
			var wantInodes []uint64
			for _, fd := range wantAttached {
				var stat unix.Stat_t
				if err = unix.Fstat(fd, &stat); err != nil {
					t.Fatal(err)
				}
				wantInodes = append(wantInodes, stat.Ino)
			}
			if !slices.Equal(attached, wantInodes) {
				t.Fatalf("attached descriptor inodes %v, want %v", attached, wantInodes)
			}
			if testCase.failRestore {
				if !errors.Is(handoverErr, unix.EPERM) || !errors.Is(handoverErr, unix.EIO) {
					t.Fatalf("unconfirmed restore lost the original or restore error: %v", handoverErr)
				}
				return
			}
			if handoverErr != nil {
				t.Fatal(handoverErr)
			}
			if len(stack.engines) != 1 || stack.engines[0] != engine || conn.engine != engine {
				t.Fatal("handover replaced the running TCP engine")
			}

			// A valid in-sequence segment on the retired path must never reach the same GoConn.
			writeTunHandoverTCP(t, oldPeer, flow, clientSeq, serverSeq, header.TCPFlagAck|header.TCPFlagPsh, "stale data")
			exchange(newPeer, "new request", "new reply")
			if err = oldPeer.SetReadDeadline(time.Now().Add(80 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			var buffer [1500]byte
			for {
				n, err := oldPeer.Read(buffer[:])
				if errors.Is(err, os.ErrDeadlineExceeded) {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				parsed, valid := parseForwardPacket(buffer[:n])
				if !valid || parsed.flowKey() != flow.reversed() {
					t.Fatalf("unexpected packet from retired FD: %v", parsed.flowKey())
				}
				segment := header.TCP(parsed.transport)
				// The peer can still have an ACK queued by the last old-path transfer.
				if len(segment.Payload()) != 0 || segment.Flags() != header.TCPFlagAck ||
					int32(segment.SequenceNumber()-oldServerEnd) > 0 || int32(segment.AckNumber()-oldClientEnd) > 0 {
					t.Fatalf("retired FD sent segment after handover: seq=%d ack=%d flags=%s payload=%d", segment.SequenceNumber(), segment.AckNumber(), segment.Flags(), len(segment.Payload()))
				}
				t.Logf("old path retained a pure ACK at seq offset %d and ack offset %d", int32(segment.SequenceNumber()-oldServerEnd), int32(segment.AckNumber()-oldClientEnd))
			}
		})
	}
}

func TestGoAndroidTunHandoverDuringClose(t *testing.T) {
	oldOwner, _ := newTunHandoverSocketPair(t)
	newOwner, _ := newTunHandoverSocketPair(t)
	stack := newTunHandoverStack(t, oldOwner)
	opening := make(chan struct{})
	allowOpen := make(chan struct{})
	releaseOpen := sync.OnceFunc(func() { close(allowOpen) })
	t.Cleanup(releaseOpen)
	type result struct {
		changed bool
		err     error
	}
	handoverDone := make(chan result, 1)
	go func() {
		changed, err := stack.HandoverAndroidTun(func(restore bool) (int, error) {
			if restore {
				return -1, errors.New("unexpected restore")
			}
			close(opening)
			<-allowOpen
			return int(newOwner.Fd()), nil
		}, nil)
		handoverDone <- result{changed, err}
	}()
	waitOwnership(t, opening)
	closed := make(chan error, 1)
	go func() { closed <- stack.Close() }()
	deadline := time.Now().Add(3 * time.Second)
	for !stack.closed.Load() {
		if time.Now().After(deadline) {
			t.Fatal("Close did not mark the stack closed during the pending handover")
		}
		runtime.Gosched()
	}
	select {
	case err := <-closed:
		t.Fatalf("Close finished before the existing handover: %v", err)
	default:
	}
	releaseOpen()
	select {
	case handover := <-handoverDone:
		if !handover.changed || handover.err != nil {
			t.Fatalf("in-flight handover changed=%v err=%v", handover.changed, handover.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("handover did not finish")
	}
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not finish after handover")
	}
	opened := false
	changed, err := stack.HandoverAndroidTun(func(bool) (int, error) {
		opened = true
		return int(oldOwner.Fd()), nil
	}, nil)
	if changed || err == nil || opened {
		t.Fatalf("after Close: handover changed=%v err=%v called opener=%v", changed, err, opened)
	}
}

func newTunHandoverStack(t *testing.T, owner *os.File) *Go {
	t.Helper()
	// The VPN owner retains its own reference while Go owns its copy.
	fd, err := unix.FcntlInt(owner.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	options := Options{MTU: 1500, FileDescriptor: fd, EXP_ExternalConfiguration: true}
	// New queries TUN flags, which the socket pair standing in for a TUN lacks.
	device := &NativeTun{tunFd: fd, tunFile: os.NewFile(uintptr(fd), "tun"), options: options}
	t.Cleanup(func() { device.Close() })
	stack, err := NewGo(StackOptions{Context: context.Background(), Tun: device, TunOptions: options, Logger: logger.NOP()})
	if err != nil {
		t.Fatal(err)
	}
	if err = stack.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stack.Close() })
	return stack
}

func newTunHandoverSocketPair(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	owner := os.NewFile(uintptr(fds[0]), "tun-owner")
	peer := os.NewFile(uintptr(fds[1]), "tun-peer")
	t.Cleanup(func() { owner.Close(); peer.Close() })
	return owner, peer
}

func writeTunHandoverTCP(t *testing.T, peer *os.File, flow flowKey, seq, ack uint32, flags header.TCPFlags, payload string) {
	t.Helper()
	packet := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize+len(payload))
	ip := header.IPv4(packet)
	ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(packet)), TTL: 64, Protocol: flow.protocol, SrcAddr: flow.source.Addr(), DstAddr: flow.destination.Addr()})
	ip.SetChecksum(^ip.CalculateChecksum())
	tcp := header.TCP(ip.Payload())
	tcp.Encode(&header.TCPFields{SrcPort: flow.source.Port(), DstPort: flow.destination.Port(), SeqNum: seq, AckNum: ack, Flags: flags, WindowSize: 65535, DataOffset: header.TCPMinimumSize})
	copy(tcp.Payload(), payload)
	pseudo := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddressSlice(), ip.DestinationAddressSlice(), uint16(len(tcp)))
	tcp.SetChecksum(^checksum.Checksum(tcp, pseudo))
	if err := peer.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Write(packet); err != nil {
		t.Fatal(err)
	}
}

func readTunHandoverTCP(t *testing.T, peer *os.File, flow flowKey, payloadSize int) header.TCP {
	t.Helper()
	if err := peer.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 1500)
	for {
		n, err := peer.Read(buffer)
		if err != nil {
			t.Fatal(err)
		}
		parsed, valid := parseForwardPacket(buffer[:n])
		if !valid || parsed.flowKey() != flow {
			t.Fatalf("unexpected packet on %s: %v", peer.Name(), parsed.flowKey())
		}
		segment := header.TCP(parsed.transport)
		if len(segment.Payload()) == payloadSize {
			return segment
		}
	}
}

func TestGoKernelHandshakeLoss(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		for _, phase := range []string{"syn_ack", "final_ack"} {
			for _, cancelHandshake := range []bool{false, true} {
				t.Run(fmt.Sprintf("ipv6=%v/phase=%s/cancel=%v", ipv6, phase, cancelHandshake), func(test *testing.T) {
					test.Parallel()
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()
					observed := make(chan *GoConn, 1)
					fixture := newKernelStackFixture(test, kernelStackConfig{mtu: 1500, ctx: ctx, handshake: func(conn *GoConn) error {
						observed <- conn
						return conn.HandshakeSuccess()
					}})
					direction, parent, flags := "ingress", "ffff:", "0x12"
					if phase == "final_ack" {
						direction, parent, flags = "root", "1:", "0x10"
					}
					protocol, offset := "ip", "33"
					if ipv6 {
						protocol, offset = "ipv6", "53"
					}
					command := []string{"qdisc", "add", "dev", fixture.options.Name, direction}
					if direction == "root" {
						command = append(command, "handle", "1:", "prio")
					}
					output, err := kernelCommand("tc", command...)
					if err != nil {
						test.Fatalf("handshake qdisc: %s: %v", output, err)
					}
					test.Cleanup(func() { kernelCommand("tc", "qdisc", "del", "dev", fixture.options.Name, direction) })
					output, err = kernelCommand("tc", "filter", "add", "dev", fixture.options.Name, "parent", parent, "protocol", protocol,
						"u32", "match", "u8", flags, "0x12", "at", offset, "action", "drop")
					if err != nil {
						test.Fatalf("handshake filter: %s: %v", output, err)
					}
					port := uint16(20000 + fixture.port.Add(1))
					accepted := make(chan kernelAccept, 1)
					fixture.access.Lock()
					fixture.tcp[port] = accepted
					fixture.access.Unlock()
					type dialResult struct {
						conn net.Conn
						err  error
					}
					dialed := make(chan dialResult, 1)
					go func() {
						conn, dialErr := fixture.dialer.DialContext(ctx, "tcp", fixture.address(ipv6, port))
						dialed <- dialResult{conn: conn, err: dialErr}
					}()
					select {
					case conn := <-observed:
						test.Cleanup(func() { conn.Close() })
					case <-time.After(time.Second):
						test.Fatal("SYN did not reach the application")
					}
					select {
					case result := <-accepted:
						test.Fatalf("handshake completed while packets were dropped: %v", result.err)
					case <-time.After(250 * time.Millisecond):
					}
					output, err = kernelCommand("tc", "-s", "filter", "show", "dev", fixture.options.Name, "parent", parent)
					if err != nil || !regexp.MustCompile(`dropped [1-9][0-9]*`).Match(output) {
						test.Fatalf("no handshake packet was dropped: %s: %v", output, err)
					}
					if cancelHandshake {
						cancel()
					} else {
						output, err = kernelCommand("tc", "qdisc", "del", "dev", fixture.options.Name, direction)
						if err != nil {
							test.Fatalf("restore handshake traffic: %s: %v", output, err)
						}
					}
					var result kernelAccept
					select {
					case result = <-accepted:
						if cancelHandshake {
							if !errors.Is(result.err, context.Canceled) {
								test.Fatalf("cancel pending handshake: %v", result.err)
							}
						} else if result.err != nil {
							test.Fatal("recover handshake:", result.err)
						}
					case <-time.After(2 * time.Second):
						test.Fatal("handshake did not react to recovery/cancellation")
					}
					select {
					case peer := <-dialed:
						if peer.conn != nil {
							defer peer.conn.Close()
						}
						if !cancelHandshake {
							if peer.err != nil {
								test.Fatal(peer.err)
							}
							peer.conn.SetDeadline(time.Now().Add(3 * time.Second))
							err = kernelTransfer(result.conn, peer.conn, kernelPayload(32769, 233), true)
							if err != nil {
								test.Fatal("stream after handshake loss:", err)
							}
						}
					case <-time.After(time.Second):
						test.Fatal("native dial remained pending")
					}
				})
			}
		}
	}
}

func TestGoKernelLinkInterruption(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		for _, mode := range []string{"write", "buffer", "splice"} {
			t.Run(fmt.Sprintf("ipv6=%v/mode=%s", ipv6, mode), func(test *testing.T) {
				test.Parallel()
				fixture := newKernelStackFixture(test, kernelStackConfig{mtu: 1500})
				var client, server net.Conn
				if mode == "splice" {
					client, server, _, _ = fixture.splicePair(test, ipv6)
				} else {
					client, server = fixture.pair(test, ipv6)
				}
				runTC := func(args ...string) []byte {
					test.Helper()
					output, err := kernelCommand("tc", args...)
					if err != nil {
						test.Fatalf("tc %v: %s: %v", args, output, err)
					}
					return output
				}
				for phase := range 3 {
					runTC("qdisc", "add", "dev", fixture.options.Name, "root", "netem", "loss", "100%")
					runTC("qdisc", "add", "dev", fixture.options.Name, "ingress")
					runTC("filter", "add", "dev", fixture.options.Name, "parent", "ffff:", "protocol", "all",
						"u32", "match", "u32", "0", "0", "action", "drop")
					written := make(chan error, 2)
					read := make(chan error, 2)
					for direction := range 2 {
						sender, receiver := client, server
						if direction == 1 {
							sender, receiver = server, client
						}
						payload := kernelPayload(256<<10|123, uint32(239+phase*7+direction))
						go func() {
							var err error
							if direction == 1 && mode == "buffer" {
								buffer := buf.NewSize(len(payload) + 128)
								buffer.Resize(128, 0)
								common.Must1(buffer.Write(payload))
								err = sender.(N.ExtendedWriter).WriteBuffer(buffer)
							} else {
								_, err = sender.Write(payload)
							}
							if err == nil && phase == 2 {
								err = N.CloseWrite(sender)
							}
							written <- err
						}()
						go func() {
							data := make([]byte, len(payload))
							_, err := io.ReadFull(receiver, data)
							if err == nil && !bytes.Equal(data, payload) {
								err = E.New("link recovery payload mismatch")
							}
							if err == nil && phase == 2 {
								_, err = receiver.Read(data[:1])
								if err == io.EOF {
									err = nil
								} else {
									err = E.New("link recovery stream end: ", err)
								}
							}
							read <- err
						}()
					}
					select {
					case err := <-read:
						test.Fatalf("phase %d: stream completed during link outage: %v", phase, err)
					case <-time.After(250 * time.Millisecond):
					}
					dropPattern := regexp.MustCompile(`dropped [1-9][0-9]*`)
					deadline := time.Now().Add(2 * time.Second)
					for {
						bothDropped := true
						for _, output := range [][]byte{
							runTC("-s", "qdisc", "show", "dev", fixture.options.Name),
							runTC("-s", "filter", "show", "dev", fixture.options.Name, "parent", "ffff:"),
						} {
							if dropPattern.Match(output) {
								continue
							}
							if time.Now().After(deadline) {
								test.Fatalf("phase %d: link outage did not drop traffic: %s", phase, output)
							}
							bothDropped = false
						}
						if bothDropped {
							break
						}
						select {
						case err := <-read:
							test.Fatalf("phase %d: stream completed during link outage: %v", phase, err)
						case <-time.After(20 * time.Millisecond):
						}
					}
					runTC("qdisc", "del", "dev", fixture.options.Name, "root")
					runTC("qdisc", "del", "dev", fixture.options.Name, "ingress")
					for range 2 {
						err := kernelTCPResult(test, written, "write through link outage")
						if err != nil {
							test.Fatal("write through link outage:", err)
						}
						err = kernelTCPResult(test, read, "read after link recovery")
						if err != nil {
							test.Fatal("read after link recovery:", err)
						}
					}
				}
			})
		}
	}
}

func configureKernelNetem(t *testing.T, options Options, impairment ...string) {
	t.Helper()
	ifbName := "ifb-" + options.Name
	impairment = append(impairment, "limit", "4096")
	commands := [][]string{
		{"ip", "link", "add", ifbName, "type", "ifb"},
		{"ip", "link", "set", ifbName, "up"},
		append([]string{"tc", "qdisc", "add", "dev", options.Name, "root", "netem"}, impairment...),
		{"tc", "qdisc", "add", "dev", options.Name, "ingress"},
		{"tc", "filter", "add", "dev", options.Name, "parent", "ffff:", "protocol", "all", "u32", "match", "u32", "0", "0", "action", "mirred", "egress", "redirect", "dev", ifbName},
		append([]string{"tc", "qdisc", "add", "dev", ifbName, "root", "netem"}, impairment...),
	}
	for index, command := range commands {
		output, err := kernelCommand(command[0], command[1:]...)
		if err != nil {
			t.Fatalf("%v: %s: %v", command, output, err)
		}
		if index == 0 {
			t.Cleanup(func() { kernelCommand("ip", "link", "delete", ifbName) })
		}
	}
}

func kernelBidirectionalDataLoss() func(kernelTCPEvent) kernelTCPAction {
	var dropped [2]bool
	return func(event kernelTCPEvent) kernelTCPAction {
		direction := 0
		if event.outgoing {
			direction = 1
		}
		if event.length > 0 && !dropped[direction] {
			dropped[direction] = true
			return kernelTCPAction{drop: true}
		}
		return kernelTCPAction{}
	}
}

func TestGoKernelBidirectionalLoss(t *testing.T) {
	previous := runtime.GOMAXPROCS(4)
	defer runtime.GOMAXPROCS(previous)
	for _, gso := range []bool{false, true} {
		for _, multiQueue := range []bool{false, true} {
			t.Run(fmt.Sprintf("gso=%v/mq=%v", gso, multiQueue), func(offloadTest *testing.T) {
				fixture, traffic := newKernelTCPFixture(offloadTest, kernelStackConfig{
					mtu: 1500, gso: gso, multiQueue: multiQueue,
					configure: func(test *testing.T, options Options) {
						configureKernelNetem(test, options, "delay", "2ms", "1ms", "loss", "1%", "reorder", "10%", "50%")
					},
				}, kernelTCPConfig{})
				for _, ipv6 := range []bool{false, true} {
					for _, splice := range []bool{false, true} {
						offloadTest.Run(fmt.Sprintf("ipv6=%v/splice=%v", ipv6, splice), func(flowTest *testing.T) {
							flowTest.Parallel()
							writer := "write"
							if splice {
								writer = "splice"
							}
							client, server, conn := traffic.pair(flowTest, fixture, ipv6, writer)
							traffic.setFilter(conn, kernelBidirectionalDataLoss())
							payload := kernelPayload(1<<20, 43)
							response := kernelPayload(1<<20, 47)
							result := make(chan error, 1)
							go func() { result <- kernelTransfer(client, server, payload, false) }()
							err := kernelTransfer(server, client, response, !splice)
							if err != nil {
								flowTest.Error("download:", err)
							}
							err = kernelTCPResult(flowTest, result, "upload through bidirectional loss")
							if err != nil {
								flowTest.Error("upload:", err)
							}
							observed := traffic.snapshot(conn.key)
							if observed.faults != 2 {
								flowTest.Fatalf("bidirectional transfer observed %d targeted data drops, expected 2", observed.faults)
							}
						})
					}
				}
			})
		}
	}
}
