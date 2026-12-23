package group

import (
	"context"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"weak"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func RegisterSelector(registry *outbound.Registry) {
	outbound.Register[option.SelectorOutboundOptions](registry, C.TypeSelector, NewSelector)
}

var (
	_ adapter.OutboundGroup = (*Selector)(nil)
	_ adapter.Referrer      = (*Selector)(nil)
)

type Selector struct {
	runtimeAccess sync.Mutex
	runtimeActive bool
	outbound.Adapter
	ctx                          context.Context
	outbound                     adapter.OutboundManager
	logger                       logger.ContextLogger
	tags                         []string
	defaultTag                   string
	outbounds                    map[string]adapter.Outbound
	selected                     atomic.Pointer[selectorSelection]
	poolProbeDefault             adapter.Outbound
	history                      *urltest.HistoryStorage
	interrupts                   *selectionInterrupts
	interruptExternalConnections bool
	ephemeralPoolProbe           bool
}

type selectorSelection struct {
	outbound      adapter.Outbound
	resetRevision uint64
}

type scopedPoolProbeSelectionKey struct{}

type scopedPoolProbeSelection struct {
	selector  *Selector
	selection *selectorSelection
}

func NewSelector(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.SelectorOutboundOptions) (adapter.Outbound, error) {
	outbound := &Selector{
		Adapter:                      outbound.NewAdapter(C.TypeSelector, tag, nil, options.Outbounds),
		ctx:                          ctx,
		outbound:                     service.FromContext[adapter.OutboundManager](ctx),
		logger:                       logger,
		tags:                         options.Outbounds,
		defaultTag:                   options.Default,
		outbounds:                    make(map[string]adapter.Outbound),
		history:                      service.PtrFromContext[urltest.HistoryStorage](ctx),
		interrupts:                   new(selectionInterrupts),
		interruptExternalConnections: options.InterruptExistConnections,
		ephemeralPoolProbe:           options.EphemeralPoolProbe,
	}
	if len(outbound.tags) == 0 {
		return nil, E.New("missing tags")
	}
	tagSet := make(map[string]struct{}, len(outbound.tags))
	for _, tag := range outbound.tags {
		_, loaded := tagSet[tag]
		if loaded {
			return nil, E.New("duplicate tag: ", tag)
		}
		tagSet[tag] = struct{}{}
	}
	return outbound, nil
}

func (s *Selector) Network() []string {
	selected := s.selectedOutbound()
	if selected == nil {
		return []string{N.NetworkTCP, N.NetworkUDP}
	}
	return selected.Network()
}

func (s *Selector) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	for i, tag := range s.tags {
		detour, loaded := s.outbound.Outbound(tag)
		if !loaded {
			return E.New("outbound ", i, " not found: ", tag)
		}
		s.outbounds[tag] = detour
	}

	if s.Tag() != "" && !s.ephemeralPoolProbe {
		cacheFile := service.FromContext[adapter.CacheFile](s.ctx)
		if cacheFile != nil {
			selected := cacheFile.LoadSelected(s.Tag())
			if selected != "" {
				detour, loaded := s.outbounds[selected]
				if loaded {
					s.selected.Store(&selectorSelection{outbound: detour})
					return nil
				}
			}
		}
	}

	initial := s.outbounds[s.tags[0]]
	if s.defaultTag != "" {
		detour, loaded := s.outbounds[s.defaultTag]
		if !loaded {
			return E.New("default outbound not found: ", s.defaultTag)
		}
		initial = detour
	}
	if s.ephemeralPoolProbe {
		s.poolProbeDefault = initial
	}
	s.selected.Store(&selectorSelection{outbound: initial})
	return nil
}

func (s *Selector) All() []string {
	return s.tags
}

func (s *Selector) Selected(network string) adapter.Outbound {
	return s.selectedOutbound()
}

func (s *Selector) selectedOutbound() adapter.Outbound {
	selection := s.selected.Load()
	if selection == nil {
		return nil
	}
	return selection.outbound
}

// PoolProbeMember reads the immutable membership of a started selector.
func (s *Selector) PoolProbeMember(tag string) (adapter.Outbound, bool) {
	member, exists := s.outbounds[tag]
	return member, exists
}

// EphemeralPoolProbe identifies the dedicated App slot resolved at construction.
func (s *Selector) EphemeralPoolProbe() bool { return s.ephemeralPoolProbe }

// PreparePoolProbeReset prepares an infallible store for a reused slot at graph publication.
func (s *Selector) PreparePoolProbeReset(revision uint64) func() {
	selection := &selectorSelection{outbound: s.poolProbeDefault, resetRevision: revision}
	return func() { s.selected.Store(selection) }
}

// ScopePoolProbeSelection captures a compatibility probe's selected member for its dial
// and any dedicated probe DNS detour. A retired graph cannot borrow a new selection.
func (s *Selector) ScopePoolProbeSelection(ctx context.Context, revision uint64) (context.Context, adapter.Outbound, func() bool) {
	selection := s.selected.Load()
	if selection == nil || selection.resetRevision > revision {
		return ctx, nil, nil
	}
	scope := scopedPoolProbeSelection{selector: s, selection: selection}
	ctx = context.WithValue(ctx, scopedPoolProbeSelectionKey{}, scope)
	if slot, found := strings.CutPrefix(s.Tag(), "probe-selector-"); found {
		ctx = urltest.ContextWithLegacyPoolProbeDNS(ctx, "dns-probe-exit-"+slot)
	}
	return ctx, selection.outbound, func() bool {
		return s.selected.Load() == selection
	}
}

func (s *Selector) AttachConnection(closer io.Closer) func() {
	return s.interrupts.unclassified.Add(closer, true)
}

func (s *Selector) AttachNetworkConnectionForSelection(network string, closer io.Closer, member, leaf adapter.Outbound) (func(), bool) {
	connections := s.interrupts.forNetwork(network)
	detach := connections.Add(closer, true)
	// A switch before registration may already have interrupted the old selection.
	if connections.rejects(true) || s.interruptExternalConnections && changedSelection(s.selectedOutbound(), member, leaf.Tag(), network) {
		detach()
		return nil, false
	}
	return detach, true
}

func (s *Selector) References() ([]string, []string) {
	selected := s.selectedOutbound()
	if selected == nil {
		return s.tags[:1], nil
	}
	return []string{selected.Tag()}, nil
}

func (s *Selector) SelectOutbound(tag string) bool {
	if control, ok := adapter.RuntimeControlFromContext(s.ctx); ok {
		source, present := adapter.RuntimeResourceSourceFromContext(s.ctx)
		if !present {
			return false
		}
		return control.SelectRuntimeOutbound(source.ID(), s.Tag(), tag)
	}
	_, accepted, effect := s.RuntimeSelect(tag)
	if effect != nil {
		effect()
	}
	return accepted
}

// RuntimeSelect mutates only the in-memory selection. The coordinator invokes
// its returned effects outside admission/lifecycle guards under ordered control
// persistence. Legacy callers keep identical synchronous effects above.
func (s *Selector) RuntimeSelect(tag string) (changed bool, accepted bool, effect func()) {
	detour, loaded := s.outbounds[tag]
	if !loaded {
		return false, false, nil
	}
	s.runtimeAccess.Lock()
	defer s.runtimeAccess.Unlock()
	next := selectorSelection{outbound: detour}
	previous := s.selectedOutbound()
	tcpChanged := RealTag(previous, N.NetworkTCP) != RealTag(detour, N.NetworkTCP)
	udpChanged := RealTag(previous, N.NetworkUDP) != RealTag(detour, N.NetworkUDP)
	interruptPrevious, changed := s.interrupts.transition(func() bool {
		for {
			current := s.selected.Load()
			if current != nil {
				if current.outbound == detour {
					return false
				}
				next.resetRevision = current.resetRevision
			}
			if s.selected.CompareAndSwap(current, &next) {
				return true
			}
		}
	}, s.interruptExternalConnections, tcpChanged, udpChanged)
	if !changed {
		return false, true, nil
	}
	return true, true, func() {
		if s.Tag() != "" && !s.ephemeralPoolProbe {
			cacheFile := service.FromContext[adapter.CacheFile](s.ctx)
			if cacheFile != nil {
				if err := cacheFile.StoreSelected(s.Tag(), tag); err != nil {
					s.logger.Error("store selected: ", err)
				}
			}
		}
		for _, closePrevious := range interruptPrevious {
			closePrevious()
		}
		if s.history != nil {
			s.history.NotifyUpdated()
		}
	}
}

// RuntimeSelectInitial is private candidate-state migration, without cache IO,
// notifications or connection interruption. It never mutates a published group.
func (s *Selector) RuntimeSelectInitial(tag string) bool {
	s.runtimeAccess.Lock()
	defer s.runtimeAccess.Unlock()
	if s.ephemeralPoolProbe || !adapter.IsRuntimePreparation(s.ctx) || s.runtimeActive {
		return false
	}
	detour, exists := s.outbounds[tag]
	if !exists {
		return false
	}
	s.selected.Store(&selectorSelection{outbound: detour})
	return true
}

func (s *Selector) RuntimeRetiredConnections() *RetiredConnections {
	if s.ephemeralPoolProbe {
		return nil
	}
	return s.interrupts.retire(s)
}

func (s *Selector) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	selection := s.selected.Load()
	var scoped bool
	if s.ephemeralPoolProbe {
		scope, loaded := ctx.Value(scopedPoolProbeSelectionKey{}).(scopedPoolProbeSelection)
		scoped = loaded && scope.selector == s
		if scoped && scope.selection != selection {
			return nil, urltest.ErrProbeNotRun
		}
	}
	selected := selection.outbound
	networkName := N.NetworkName(network)
	selectedTag := RealTag(selected, networkName)
	conn, err := selected.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	isExternal := interrupt.IsExternalConnectionFromContext(ctx)
	connections := s.interrupts.forNetwork(networkName)
	registered := outbound.NewRuntimeInterruptConn(&connections.Group, conn, isExternal)
	// Register before checking so a concurrent switch cannot miss this dial.
	if scoped && s.selected.Load() != selection {
		return nil, closeRejectedGroupConnection(urltest.ErrProbeNotRun, registered, conn)
	}
	if connections.rejects(isExternal) || (!isExternal || s.interruptExternalConnections) && changedSelection(s.selectedOutbound(), selected, selectedTag, networkName) {
		return nil, closeRejectedGroupConnection(net.ErrClosed, registered, conn)
	}
	return registered, nil
}

func closeRejectedGroupConnection(cause error, registered, conn io.Closer) error {
	closeErr := registered.Close()
	if wait, ok := outbound.RuntimeConnectionCloseWaiter(conn); ok {
		closeErr = wait()
	} else if closeErr != nil {
		closeErr = tls.NewRuntimeCleanupError(closeErr)
	}
	return E.Errors(cause, closeErr)
}

func (s *Selector) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	selected := s.selectedOutbound()
	selectedTag := RealTag(selected, N.NetworkUDP)
	conn, err := selected.ListenPacket(ctx, destination)
	if err != nil {
		return nil, err
	}
	isExternal := interrupt.IsExternalConnectionFromContext(ctx)
	connections := &s.interrupts.udp
	registered := outbound.NewRuntimeInterruptPacketConn(&connections.Group, conn, isExternal)
	if connections.rejects(isExternal) || (!isExternal || s.interruptExternalConnections) && changedSelection(s.selectedOutbound(), selected, selectedTag, N.NetworkUDP) {
		return nil, closeRejectedGroupConnection(net.ErrClosed, registered, conn)
	}
	return registered, nil
}

func RealTag(detour adapter.Outbound, network string) string {
	for detour != nil {
		group, isGroup := detour.(adapter.OutboundGroup)
		if !isGroup {
			return detour.Tag()
		}
		detour = group.Selected(network)
	}
	return ""
}

func changedSelection(current, member adapter.Outbound, leaf, network string) bool {
	// If this group kept its member, the nested group owns its own switch.
	return current != member && RealTag(current, network) != leaf
}

func (s *Selector) RuntimeActivate() {
	s.runtimeAccess.Lock()
	s.runtimeActive = true
	s.runtimeAccess.Unlock()
}

type selectionInterrupt struct {
	interrupt.Group
	rejected atomic.Uint32
}

const (
	rejectInternal = 1 << iota
	rejectExternal
)

func (s *selectionInterrupt) rejects(external bool) bool {
	if external {
		return s.rejected.Load()&rejectExternal != 0
	}
	return s.rejected.Load()&rejectInternal != 0
}

type selectionInterrupts struct {
	tcp, udp, unclassified selectionInterrupt
}

func (s *selectionInterrupts) forNetwork(network string) *selectionInterrupt {
	switch network {
	case N.NetworkTCP:
		return &s.tcp
	case N.NetworkUDP:
		return &s.udp
	default:
		return &s.unclassified
	}
}

func (s *selectionInterrupts) transition(publish func() bool, external, tcp, udp bool) ([]func(), bool) {
	var effects []func()
	wrap := func(connections *selectionInterrupt) {
		commit := publish
		publish = func() bool {
			effect := connections.Transition(commit, external)
			if effect == nil {
				return false
			}
			effects = append(effects, effect)
			return true
		}
	}
	if tcp {
		wrap(&s.tcp)
	}
	if udp {
		wrap(&s.udp)
	}
	if tcp || udp {
		wrap(&s.unclassified)
	}
	changed := publish()
	return effects, changed
}

// RetiredConnections retains no outbound or graph. Registered flows and calls
// that can still register keep their own interrupt groups alive.
type RetiredConnections struct {
	tag            string
	interrupts     weak.Pointer[selectionInterrupts]
	tcpTag, udpTag string
}

func (s *selectionInterrupts) retire(outbound adapter.Outbound) *RetiredConnections {
	return &RetiredConnections{
		tag: outbound.Tag(), interrupts: weak.Make(s),
		tcpTag: RealTag(outbound, N.NetworkTCP), udpTag: RealTag(outbound, N.NetworkUDP),
	}
}

func (s *RetiredConnections) Tag() string { return s.tag }

type SelectionTargets struct {
	TCP, UDP          string
	InterruptExternal bool
}

func RuntimeSelectionTargets(outbound adapter.Outbound) (SelectionTargets, bool) {
	var targets SelectionTargets
	switch outbound := outbound.(type) {
	case *Selector:
		targets.InterruptExternal = outbound.interruptExternalConnections
	case *URLTest:
		targets.InterruptExternal = outbound.interruptExternalConnections
	default:
		return targets, false
	}
	targets.TCP, targets.UDP = RealTag(outbound, N.NetworkTCP), RealTag(outbound, N.NetworkUDP)
	return targets, true
}

// PrepareSelection fences late registrations at publication. Socket closes
// run separately after the publisher has released its locks.
func (s *RetiredConnections) PrepareSelection(targets SelectionTargets) (activate, closePrevious func(), live bool) {
	connections := s.interrupts.Value()
	if connections == nil {
		return nil, nil, false
	}
	tcpChanged, udpChanged := targets.TCP != s.tcpTag, targets.UDP != s.udpTag
	if !tcpChanged && !udpChanged {
		return nil, nil, true
	}
	reject := uint32(rejectInternal)
	if targets.InterruptExternal {
		reject |= rejectExternal
	}
	activate = func() {
		s.tcpTag, s.udpTag = targets.TCP, targets.UDP
		if tcpChanged {
			connections.tcp.rejected.Or(reject)
		}
		if udpChanged {
			connections.udp.rejected.Or(reject)
		}
		connections.unclassified.rejected.Or(reject)
	}
	return activate, func() {
		if tcpChanged {
			connections.tcp.Interrupt(targets.InterruptExternal)
		}
		if udpChanged {
			connections.udp.Interrupt(targets.InterruptExternal)
		}
		connections.unclassified.Interrupt(targets.InterruptExternal)
	}, true
}
