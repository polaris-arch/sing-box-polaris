//go:build darwin && !ios && cgo

package settings

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#cgo LDFLAGS: -framework CoreWLAN -framework Foundation
#include "wifi_darwin.h"
*/
import "C"

import (
	"context"
	"errors"
	"runtime/cgo"
	"sync"
	"unicode/utf8"
	"unsafe"

	"github.com/sagernet/sing-box/adapter"
)

type darwinWIFIMonitor struct {
	callback func(context.Context)
	access   sync.Mutex
	client   unsafe.Pointer
	handle   cgo.Handle
	cancel   context.CancelFunc
	done     chan struct{}
}

func NewWIFIMonitor(callback func(context.Context)) (WIFIMonitor, error) {
	client := C.box_wifi_open()
	if client == nil {
		return nil, errors.New("initialize CoreWLAN client")
	}
	return &darwinWIFIMonitor{callback: callback, client: client}, nil
}

func (m *darwinWIFIMonitor) ReadWIFIState(ctx context.Context) adapter.WIFIState {
	m.access.Lock()
	if m.client == nil || ctx.Err() != nil {
		m.access.Unlock()
		return adapter.WIFIState{}
	}
	snapshot := C.box_wifi_read(m.client)
	m.access.Unlock()
	if snapshot == 0 {
		return adapter.WIFIState{}
	}
	defer C.CFRelease(C.CFTypeRef(snapshot))
	if ctx.Err() != nil {
		return adapter.WIFIState{}
	}

	state := adapter.WIFIState{SSIDComplete: true}
	count := int(C.CFDataGetLength(snapshot)) / C.sizeof_box_wifi_association
	if count == 0 {
		return state
	}
	data := (*C.box_wifi_association)(unsafe.Pointer(C.CFDataGetBytePtr(snapshot)))
	for _, association := range unsafe.Slice(data, count) {
		if association.not_associated {
			continue
		}
		ssid := C.GoStringN(&association.ssid[0], C.int(association.ssid_length))
		if ssid == "" || !utf8.ValidString(ssid) {
			state.SSIDComplete = false
			continue
		}
		bssid := adapter.NormalizeWIFIBSSID(C.GoString(&association.bssid[0]))
		addWIFIAssociation(&state, ssid, bssid)
	}
	return state
}

func (m *darwinWIFIMonitor) Start() error {
	m.access.Lock()
	defer m.access.Unlock()
	if m.client == nil {
		return errors.New("CoreWLAN client closed")
	}
	if m.callback == nil || m.handle != 0 {
		return nil
	}
	events := make(chan struct{}, 1)
	handle := cgo.NewHandle(events)
	if !C.box_wifi_watch(m.client, C.uintptr_t(handle)) {
		handle.Delete()
		return errors.New("subscribe to CoreWLAN events")
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.handle, m.cancel, m.done = handle, cancel, make(chan struct{})
	go m.watch(ctx, events, m.done)
	return nil
}

func (m *darwinWIFIMonitor) watch(ctx context.Context, events <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	for ctx.Err() == nil {
		m.callback(ctx)
		select {
		case <-ctx.Done():
			return
		case <-events:
		}
	}
}

//export box_wifi_changed
func box_wifi_changed(handle C.uintptr_t) {
	events := cgo.Handle(handle).Value().(chan struct{})
	select {
	case events <- struct{}{}:
	default:
	}
}

func (m *darwinWIFIMonitor) Close() error {
	m.access.Lock()
	client := m.client
	m.client = nil
	handle, cancel, done := m.handle, m.cancel, m.done
	if cancel != nil {
		cancel()
	}
	m.access.Unlock()
	if client == nil {
		return nil
	}
	stopped := C.box_wifi_close(client)
	if handle != 0 {
		handle.Delete()
		<-done
	}
	if !stopped {
		return errors.New("stop CoreWLAN events")
	}
	return nil
}
