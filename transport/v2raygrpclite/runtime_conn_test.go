package v2raygrpclite

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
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

func TestLateGunConnCloseJoinsSetupAndBodyClose(t *testing.T) {
	writer := &runtimeCloseBarrier{entered: make(chan struct{}), finish: make(chan struct{})}
	close(writer.finish)
	bodyCloseErr := errors.New("response body close failed")
	body := &runtimeCloseBarrier{entered: make(chan struct{}), finish: make(chan struct{}), err: bodyCloseErr}
	conn := newLateGunConn(writer, func() {})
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
