package daemon

import "github.com/sagernet/sing-box/common/trafficcontrol"

type WidgetStatus struct {
	TrafficAvailable     bool
	UplinkTotal          int64
	DownlinkTotal        int64
	CellularTotal        int64
	NonCellularTotal     int64
	ConnectionsSucceeded int64
	ConnectionsFailed    int64
}

// Both fields are guarded by StartedService.serviceAccess. The retiring
// instance remains readable while close joins its active traffic writers.
type widgetTraffic struct {
	retiring *Instance
	retired  WidgetStatus
}

func (w *WidgetStatus) addTraffic(traffic *trafficcontrol.Manager) {
	if traffic == nil {
		return
	}
	up, down, cellular, nonCellular := traffic.TotalsByNetwork()
	succeeded, failed := traffic.ConnectionSetupTotals()
	w.TrafficAvailable = true
	w.UplinkTotal += up
	w.DownlinkTotal += down
	w.CellularTotal += cellular
	w.NonCellularTotal += nonCellular
	w.ConnectionsSucceeded += succeeded
	w.ConnectionsFailed += failed
}

func (s *StartedService) detachInstanceLocked() {
	if s.widgetTraffic != nil {
		s.widgetTraffic.retiring = s.instance
	}
	s.instance = nil
}

func (s *StartedService) retireWidgetTraffic(instance *Instance) {
	if s.widgetTraffic == nil {
		return
	}
	s.serviceAccess.Lock()
	defer s.serviceAccess.Unlock()
	s.widgetTraffic.retired.addTraffic(instance.trafficManager)
	s.widgetTraffic.retiring = nil
}

// ReadWidgetStatus returns cumulative traffic over this service host's runs.
func (s *StartedService) ReadWidgetStatus() *WidgetStatus {
	result := new(WidgetStatus)
	if s.widgetTraffic == nil {
		return result
	}
	s.serviceAccess.RLock()
	defer s.serviceAccess.RUnlock()
	*result = s.widgetTraffic.retired
	instance := s.instance
	if instance == nil {
		instance = s.widgetTraffic.retiring
	}
	if instance != nil {
		result.addTraffic(instance.trafficManager)
	}
	return result
}
