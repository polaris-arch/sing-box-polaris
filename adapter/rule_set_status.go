package adapter

// Optional read-only capability. ActiveDigest describes accepted bytes, not the
// file currently on disk. An empty digest is not an acknowledgement.
type RuleSetLoadStatus struct {
	ActiveDigest string
	Revision     uint64
	WatcherState string
	LastError    string
	Closed       bool
}
type RuleSetStatusProvider interface{ RuleSetStatus() RuleSetLoadStatus }

// RuntimeLocalRuleSetStatusView reports the source bytes frozen into this
// leased graph. Its managed-source revision is the graph's applied revision.
type RuntimeLocalRuleSetStatusView interface {
	RuntimeLocalRuleSetStatus(tag string) (RuleSetLoadStatus, bool)
}
