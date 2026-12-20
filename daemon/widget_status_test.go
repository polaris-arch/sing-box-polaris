package daemon

import (
	"sync"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
)

func TestWidgetTrafficRetainsReloadAndStopTails(t *testing.T) {
	host, _ := retirementPureHost(t)
	host.widgetTraffic = new(widgetTraffic)
	assertStatus := func(want WidgetStatus) {
		t.Helper()
		if got := *host.ReadWidgetStatus(); got != want {
			t.Fatalf("widget status = %+v, want %+v", got, want)
		}
	}
	assertStatus(WidgetStatus{})
	const config = `{"dns":{"servers":[{"type":"local","tag":"system"}]}}`
	if err := host.StartOrReloadService(t.Context(), config, &OverrideOptions{}); err != nil {
		t.Fatal(err)
	}
	defer host.CloseService()
	old := host.Instance()
	oldStats := old.TrafficManager()
	oldFlow := snapshotTestConnection(t, oldStats, "old").Metadata()
	assertStatus(WidgetStatus{TrafficAvailable: true})
	oldStats.SetNetworkType(C.InterfaceTypeWIFI, true)
	oldFlow.Upload.Add(10)
	oldFlow.Download.Add(5)
	oldStats.RecordConnectionSetup(true)
	if err := host.StartOrReloadService(t.Context(), `{`, &OverrideOptions{}); err == nil || host.Instance() != old {
		t.Fatalf("expected failed preflight with original instance intact: %v", err)
	}
	assertStatus(WidgetStatus{TrafficAvailable: true, UplinkTotal: 10, DownlinkTotal: 5, NonCellularTotal: 15, ConnectionsSucceeded: 1})

	snapshot, err := old.Box().AcquireReferenceSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	releaseOld := sync.OnceFunc(snapshot.Lease.Release)
	defer releaseOld()
	preparing, proceed := make(chan struct{}), make(chan struct{})
	allowReload := sync.OnceFunc(func() { close(proceed) })
	defer allowReload()
	reload := make(chan error, 1)
	go func() {
		reload <- host.StartOrReloadServiceWithBeforeStart(t.Context(), config, &OverrideOptions{}, func() {
			close(preparing)
			<-proceed
		})
	}()
	select {
	case <-preparing:
	case <-time.After(time.Second):
		t.Fatal("reload did not reach preflight completion")
	}
	oldStats.SetNetworkType(C.InterfaceTypeCellular, true)
	oldFlow.Upload.Add(7)
	oldFlow.Download.Add(3)
	oldStats.RecordConnectionSetup(false)
	assertStatus(WidgetStatus{TrafficAvailable: true, UplinkTotal: 17, DownlinkTotal: 8, CellularTotal: 10, NonCellularTotal: 15, ConnectionsSucceeded: 1, ConnectionsFailed: 1})
	allowReload()
	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for host.Instance() == old {
		select {
		case <-tick.C:
		case <-deadline.C:
			t.Fatal("reload did not detach the original instance")
		}
	}
	if host.Instance() != nil {
		t.Fatal("replacement started before the original instance drained")
	}
	oldFlow.Upload.Add(11)
	oldFlow.Download.Add(4)
	oldStats.RecordConnectionSetup(true)
	want := WidgetStatus{TrafficAvailable: true, UplinkTotal: 28, DownlinkTotal: 12, CellularTotal: 25, NonCellularTotal: 15, ConnectionsSucceeded: 2, ConnectionsFailed: 1}
	assertStatus(want)
	releaseOld()
	if err = admissionAwait(t, reload); err != nil {
		t.Fatal(err)
	}
	assertStatus(want)
	if live := host.readStatus(); !live.TrafficAvailable || live.UplinkTotal != 0 || live.DownlinkTotal != 0 {
		t.Fatalf("daemon status stopped reporting the current run: %+v", live)
	}

	nextStats := host.Instance().TrafficManager()
	nextFlow := snapshotTestConnection(t, nextStats, "replacement").Metadata()
	nextFlow.Upload.Add(13)
	nextStats.RecordConnectionSetup(true)
	if err = host.CloseService(); err != nil {
		t.Fatal(err)
	}
	want.UplinkTotal += 13
	want.ConnectionsSucceeded++
	assertStatus(want)
	if live := host.readStatus(); live.TrafficAvailable || live.UplinkTotal != 0 || live.DownlinkTotal != 0 {
		t.Fatalf("stopped daemon status retained earlier runs: %+v", live)
	}
	if err = host.CloseService(); err != nil {
		t.Fatal(err)
	}
	assertStatus(want)
}
