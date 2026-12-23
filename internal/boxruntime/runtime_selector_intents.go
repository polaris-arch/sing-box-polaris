package boxruntime

import (
	"context"
	"errors"
	"slices"
	"sort"
	"strconv"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing/common/json"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// An explicit intent selects a member after comparing the current TCP path.
// PinCurrentTCP requires a confirmed winner for both network types.
type RuntimeSelectorIntent struct {
	Group                 string   `json:"group"`
	Selected              string   `json:"selected"`
	ExpectedSelectionPath []string `json:"expected_selection_path"`
	PinCurrentTCP         bool     `json:"pin_current_tcp"`
}

func cloneRuntimeSelectorIntents(values []RuntimeSelectorIntent) []RuntimeSelectorIntent {
	result := append([]RuntimeSelectorIntent(nil), values...)
	for index := range result {
		result[index].ExpectedSelectionPath = append([]string(nil), result[index].ExpectedSelectionPath...)
	}
	return result
}

func runtimeValidateSelectorIntents(options option.Options, intents []RuntimeSelectorIntent) ([]byte, error) {
	if len(intents) > 256 {
		return nil, errors.New("selector intent budget exceeded")
	}
	encoded, err := json.Marshal(intents)
	if err != nil || len(encoded) > 256<<10 {
		return nil, errors.New("selector intent byte budget exceeded")
	}
	if len(intents) == 0 {
		return encoded, nil
	}
	seen := make(map[string]bool)
	probeSlots := appProbeSelectors(options)
	for _, intent := range intents {
		if intent.Group == "" || intent.Selected == "" || seen[intent.Group] || len(intent.ExpectedSelectionPath) > 64 {
			return nil, errors.New("invalid or duplicate selector intent")
		}
		if probeSlots[intent.Group] {
			return nil, errors.New("selector intent cannot persist an ephemeral pool probe slot")
		}
		seen[intent.Group] = true
		if intent.PinCurrentTCP {
			if len(intent.ExpectedSelectionPath) < 2 || intent.Selected != intent.ExpectedSelectionPath[len(intent.ExpectedSelectionPath)-1] {
				return nil, errors.New("pin target differs from confirmed TCP winner")
			}
			physical := false
			for _, outbound := range options.Outbounds {
				if outbound.Tag == intent.Selected {
					physical = outbound.Type != C.TypeSelector && outbound.Type != C.TypeURLTest
				}
			}
			for _, endpoint := range options.Endpoints {
				if endpoint.Tag == intent.Selected {
					physical = true
				}
			}
			if !physical {
				return nil, errors.New("pin target is not a physical candidate node")
			}
		}
		found := false
		for _, outbound := range options.Outbounds {
			if outbound.Tag != intent.Group {
				continue
			}
			if outbound.Type != C.TypeSelector {
				return nil, errors.New("selector intent target is not a selector")
			}
			selector, ok := outbound.Options.(*option.SelectorOutboundOptions)
			if !ok {
				return nil, errors.New("invalid selector options")
			}
			found = found || slices.Contains(selector.Outbounds, intent.Selected)
		}
		if !found {
			return nil, errors.New("selector intent target or member missing")
		}
	}
	return encoded, nil
}

// A selector that retains its immediate member delegates the switch to the
// changed child, just as it does for an ordinary in-place selection.
// The outbounds already carry probe ownership from before rule sources were inlined.
func runtimeSelectorSwitchInterrupts(intents []RuntimeSelectorIntent, outbounds []option.Outbound, current []*runtimeResource) map[string]bool {
	configured := make(map[string]*option.SelectorOutboundOptions)
	for index, outbound := range outbounds {
		if selector, ok := outbound.Options.(*option.SelectorOutboundOptions); ok && !selector.EphemeralPoolProbe {
			tag := outbound.Tag
			if tag == "" {
				tag = strconv.Itoa(index)
			}
			configured[tag] = selector
		}
	}
	changed := make(map[string]bool, len(intents))
	for _, intent := range intents {
		if len(intent.ExpectedSelectionPath) > 1 && intent.ExpectedSelectionPath[1] != intent.Selected {
			changed[intent.Group] = configured[intent.Group].InterruptExistConnections
		}
	}
	interrupts := make(map[string]bool)
	for _, resource := range current {
		for _, component := range resource.components {
			outbound := component.outbound
			for outbound != nil {
				tag := outbound.Tag()
				if external, switched := changed[tag]; switched {
					interrupts[component.outbound.Tag()] = external
					break
				}
				selector, ok := outbound.(*group.Selector)
				candidate := configured[tag]
				if !ok || candidate == nil || selector.EphemeralPoolProbe() {
					break
				}
				outbound = selector.Selected(N.NetworkTCP)
				if outbound == nil {
					break
				}
				if !slices.Contains(candidate.Outbounds, outbound.Tag()) {
					interrupts[component.outbound.Tag()] = candidate.InterruptExistConnections
					break
				}
			}
		}
	}
	return interrupts
}

func runtimeSelectorRetirementImpacts(intents []RuntimeSelectorIntent, configs map[string]runtimeNodeOptions, replaced map[string]bool, current []*runtimeResource, selectionInterrupts map[string]bool) []RuntimeImpact {
	previousGroups := make(map[string]adapter.OutboundGroup)
	for _, resource := range current {
		for _, component := range resource.components {
			switch outbound := component.outbound.(type) {
			case *group.Selector:
				if !outbound.EphemeralPoolProbe() {
					previousGroups[outbound.Tag()] = outbound
				}
			case *group.URLTest:
				previousGroups[outbound.Tag()] = outbound
			}
		}
	}
	byGroup := make(map[string]RuntimeSelectorIntent, len(intents))
	for _, intent := range intents {
		byGroup[intent.Group] = intent
	}
	var impacts []RuntimeImpact
	for tag, previous := range previousGroups {
		name := "outbound:" + tag
		configured := configs[name].outbound
		if !replaced[name] || configured == nil {
			continue
		}
		interrupt, switched := selectionInterrupts[tag]
		if !switched && !runtimeSelectorPathMayChange(previous, configs, replaced) {
			continue
		}
		var external bool
		switch options := configured.Options.(type) {
		case *option.SelectorOutboundOptions:
			external = options.InterruptExistConnections
		case *option.URLTestOutboundOptions:
			external = options.InterruptExistConnections
		default:
			continue
		}
		if switched {
			external = interrupt
		}
		tcp, udp := true, true
		if intent, exists := byGroup[tag]; exists {
			selected := configs["outbound:"+intent.Selected].outbound
			if selected == nil || (selected.Type != C.TypeSelector && selected.Type != C.TypeURLTest) {
				// Apply rechecks the old TCP path. Only a path of manual
				// selectors also fixes the old UDP leaf to the same target.
				path := intent.ExpectedSelectionPath
				if path[len(path)-1] == intent.Selected {
					tcp = false
					udp = slices.ContainsFunc(path[:len(path)-1], func(tag string) bool {
						_, selector := previousGroups[tag].(*group.Selector)
						return !selector
					})
				}
			}
		}
		var classes []string
		if tcp {
			classes = append(classes, "internal TCP connections on a changed leaf")
		}
		if udp {
			classes = append(classes, "internal UDP associations on a changed leaf")
		}
		if external && tcp {
			classes = append(classes, "inbound TCP connections on a changed leaf")
		}
		if external && udp {
			classes = append(classes, "inbound UDP associations on a changed leaf")
		}
		if len(classes) != 0 {
			impacts = append(impacts, RuntimeImpact{
				Path:                   "outbounds." + tag,
				UpdateClass:            "LOCAL_REPLACE",
				Reason:                 "connections registered with the retired group can be interrupted when their selected leaf changes",
				AffectedSessionClasses: classes,
			})
		}
	}
	sort.Slice(impacts, func(i, j int) bool { return impacts[i].Path < impacts[j].Path })
	return impacts
}

// Retaining member tags can change the leaf if a member's role changes or
// a replacement automatic group falls back before it has measurements.
func runtimeSelectorPathMayChange(outbound adapter.Outbound, configs map[string]runtimeNodeOptions, replaced map[string]bool) bool {
	for outbound != nil {
		name := "outbound:" + outbound.Tag()
		configured := configs[name].outbound
		switch previous := outbound.(type) {
		case *group.URLTest:
			return configured == nil || replaced[name]
		case *group.Selector:
			if configured == nil {
				return true
			}
			options, selector := configured.Options.(*option.SelectorOutboundOptions)
			if !selector || previous.EphemeralPoolProbe() != options.EphemeralPoolProbe {
				return true
			}
			if !replaced[name] {
				return false
			}
			outbound = previous.Selected(N.NetworkTCP)
		default:
			return configured != nil && (configured.Type == C.TypeSelector || configured.Type == C.TypeURLTest)
		}
	}
	return false
}

// Caller holds controlEffects. Automatic URLTest publications are frozen as
// well, in stable tag order. The returned release retains all exact old owners
// until CAS and publication finish. No network or persistence work runs here.
func (c *runtimeCoordinator) lockRuntimeSelectorIntents(ctx context.Context, expected RuntimeIdentity, intents []RuntimeSelectorIntent) (func(), error) {
	if len(intents) == 0 {
		return func() {}, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.access.Lock()
	current := !c.stopped && c.active == expected
	c.access.Unlock()
	if !current {
		return nil, errors.New("selector identity changed")
	}
	lease, err := c.store.Acquire()
	if err != nil {
		return nil, err
	}
	view, ok := lease.View().(*runtimeView)
	if !ok || view.identity != expected.graphRevision() {
		lease.Release()
		return nil, errors.New("selector graph changed")
	}
	outbounds := append([]adapter.Outbound(nil), view.outbounds.Outbounds()...)
	sort.Slice(outbounds, func(i, j int) bool { return outbounds[i].Tag() < outbounds[j].Tag() })
	var unlocks []func()
	release := func() {
		for _, value := range slices.Backward(unlocks) {
			value()
		}
		lease.Release()
	}
	for _, outbound := range outbounds {
		if locker, ok := outbound.(interface{ RuntimeLockSelection() func() }); ok {
			unlocks = append(unlocks, locker.RuntimeLockSelection())
		}
	}
	for _, intent := range intents {
		path := intent.ExpectedSelectionPath
		current, exists := view.outbounds.Outbound(intent.Group)
		if len(path) == 0 {
			if exists {
				release()
				return nil, errors.New("expected absent selector already exists")
			}
			continue
		}
		if !exists || path[0] != intent.Group {
			release()
			return nil, errors.New("selector CAS path changed")
		}
		visited := make(map[string]bool)
		for index, tag := range path {
			if current == nil || current.Tag() != tag || visited[tag] {
				release()
				return nil, errors.New("selector CAS path changed")
			}
			visited[tag] = true
			group, isGroup := current.(adapter.OutboundGroup)
			if index == len(path)-1 {
				if isGroup {
					release()
					return nil, errors.New("selector CAS path does not end at a physical node")
				}
				break
			}
			if !isGroup {
				release()
				return nil, errors.New("selector CAS path exceeds physical node")
			}
			if snapshot, ok := current.(interface{ RuntimeSelectionSnapshot() adapter.Outbound }); intent.PinCurrentTCP && ok {
				current = snapshot.RuntimeSelectionSnapshot()
			} else {
				current = group.Selected(N.NetworkTCP)
			}
		}
	}
	return release, nil
}

func (s *Box) applyRuntimeSelectorIntents(g *preparedRuntimeGraph, intents []RuntimeSelectorIntent) error {
	for _, intent := range intents {
		applied := false
		for _, resource := range g.created {
			for _, component := range resource.components {
				if component.outbound == nil || component.outbound.Tag() != intent.Group {
					continue
				}
				selector, ok := component.outbound.(interface{ RuntimeSelectInitial(string) bool })
				if !ok || !selector.RuntimeSelectInitial(intent.Selected) {
					return errors.New("candidate selector intent rejected")
				}
				applied = true
			}
		}
		if !applied {
			return errors.New("selector intent has no private candidate owner")
		}
	}
	return nil
}

// This fallible durable tail is deliberately outside atomic publication. Failure
// retains COMMITTED_DURABILITY_PENDING; it never rolls back the published graph.
func runtimePersistSelectorIntents(ctx context.Context, intents []RuntimeSelectorIntent) error {
	if len(intents) == 0 {
		return nil
	}
	cache := service.FromContext[adapter.CacheFile](ctx)
	if cache == nil {
		return errors.New("selector durability backend unavailable")
	}
	for _, intent := range intents {
		if err := cache.StoreSelected(intent.Group, intent.Selected); err != nil {
			return err
		}
	}
	return nil
}
