package libbox

type WidgetStatus struct {
	TrafficAvailable     bool
	UplinkTotal          int64
	DownlinkTotal        int64
	CellularTotal        int64
	NonCellularTotal     int64
	ConnectionsSucceeded int64
	ConnectionsFailed    int64
}
