package group

import "github.com/sagernet/sing-box/adapter"

// SelectionStep identifies a group publication or the final outbound instance.
// The version is comparable and remains unchanged when that group's selected
// member for this network has not changed.
type SelectionStep struct {
	Outbound adapter.Outbound
	version  any
}

// SelectionPath follows the current network-specific choices down to the leaf.
// A missing selection or a cycle cannot admit a pooled request.
func SelectionPath(detour adapter.Outbound, network string) []SelectionStep {
	var path []SelectionStep
	seen := make(map[string]bool)
	for detour != nil {
		step := SelectionStep{Outbound: detour}
		group, isGroup := detour.(adapter.OutboundGroup)
		if !isGroup {
			return append(path, step)
		}
		tag := group.Tag()
		if seen[tag] {
			return nil
		}
		seen[tag] = true
		switch selector := group.(type) {
		case *Selector:
			selection := selector.selected.Load()
			if selection == nil {
				return nil
			}
			detour, step.version = selection.outbound, selection
		case *URLTest:
			detour, step.version = selector.selectedOutbound(network)
		default:
			detour = group.Selected(network)
		}
		path = append(path, step)
	}
	return nil
}

// URLTestTarget freezes the concrete dialer and history key together before a
// probe starts. Changing a selector while it runs cannot relabel its result.
func URLTestTarget(detour adapter.Outbound, network string) (adapter.Outbound, string) {
	path := SelectionPath(detour, network)
	if len(path) == 0 {
		return nil, ""
	}
	leaf := path[len(path)-1].Outbound
	return leaf, leaf.Tag()
}
