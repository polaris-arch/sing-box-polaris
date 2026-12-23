package dhcp

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/dns/transport/lifecycle"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/insomniacslk/dhcp/dhcpv4"
	mDNS "github.com/miekg/dns"
	"golang.org/x/sync/semaphore"
)

func RegisterTransport(registry *dns.TransportRegistry) {
	dns.RegisterTransport[option.DHCPDNSServerOptions](registry, C.DNSTypeDHCP, NewTransport)
}

var (
	_ adapter.DNSTransport                  = (*Transport)(nil)
	_ adapter.DNSTransportWithConfiguration = (*Transport)(nil)
	_ adapter.DNSTransportWithEnvironment   = (*Transport)(nil)
)

var errInterfaceIsCellular = E.New("interface is cellular")

type Transport struct {
	work              lifecycle.Work
	producers         lifecycle.Work
	runtimeResource   adapter.RuntimeResourceSource
	operationCtx      context.Context
	operationCancel   context.CancelFunc
	producerCtx       context.Context
	producerCancel    context.CancelFunc
	runtimeOnce       sync.Once
	startOnce         sync.Once
	startErr          error
	closeOnce         sync.Once
	closeErr          error
	constructionOwned bool
	serverScopes      lifecycle.Scopes
	idleAccess        sync.Mutex
	idleDisabled      bool
	discoveryErrors   discoverySocketErrors
	unregister        func()

	dns.TransportAdapter
	ctx               context.Context
	dialer            N.Dialer
	logger            logger.ContextLogger
	networkManager    adapter.NetworkManager
	platformInterface adapter.PlatformInterface
	interfaceName     string
	refresh           lifecycle.CoalescedRefresh
	refreshAccess     *semaphore.Weighted
	savedState        atomic.Pointer[transportState]
	bindInterface     atomic.Pointer[control.Interface]
	attempts          int
	optional          bool
}

type transportState struct {
	updatedAt        time.Time
	lastError        error
	search           []string
	servers          []M.Socksaddr
	serverTransports []adapter.DNSTransport
	serverScope      *adapter.Scope
}

func NewTransport(ctx context.Context, logger log.ContextLogger, tag string, options option.DHCPDNSServerOptions) (adapter.DNSTransport, error) {
	transportDialer, err := dns.NewLocalDialer(ctx, options.LocalDNSServerOptions)
	if err != nil {
		return nil, err
	}
	t := &Transport{
		TransportAdapter:  dns.NewTransportAdapterWithLocalOptions(C.DNSTypeDHCP, tag, options.LocalDNSServerOptions),
		ctx:               ctx,
		dialer:            transportDialer,
		logger:            logger,
		networkManager:    service.FromContext[adapter.NetworkManager](ctx),
		platformInterface: service.FromContext[adapter.PlatformInterface](ctx),
		interfaceName:     options.Interface,
		attempts:          2,
	}
	t.initRuntime()
	t.constructionOwned, err = lifecycle.ConstructionCleanup(ctx, t.close)
	if err != nil {
		return nil, err
	}
	return t, nil
}

func NewRawTransport(transportAdapter dns.TransportAdapter, ctx context.Context, dialer N.Dialer, logger log.ContextLogger) *Transport {
	return &Transport{
		TransportAdapter:  transportAdapter,
		ctx:               ctx,
		dialer:            dialer,
		logger:            logger,
		networkManager:    service.FromContext[adapter.NetworkManager](ctx),
		platformInterface: service.FromContext[adapter.PlatformInterface](ctx),
		attempts:          2,
		optional:          true,
	}
}

func (t *Transport) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	t.initRuntime()
	t.startOnce.Do(func() {
		if !t.constructionOwned {
			_, t.startErr = lifecycle.ConstructionCleanup(adapter.ContextWithConstructionScope(context.Background(), scope), t.close)
		}
	})
	if t.startErr != nil {
		return t.startErr
	}
	done, ok := t.work.Reserve()
	if !ok {
		return lifecycle.ErrStopped
	}
	defer done()
	if scope.Context().Err() != nil {
		return scope.Context().Err()
	}
	if stage != adapter.StartStateStart {
		return nil
	}
	if t.interfaceName == "" {
		interfaceMonitor := t.networkManager.InterfaceMonitor()
		if interfaceMonitor == nil {
			return E.New("missing monitor for auto DHCP, set route.auto_detect_interface")
		}
		interfaceCallback := interfaceMonitor.RegisterCallback(func(defaultInterface *control.Interface, flags int) {
			t.interfaceUpdated(t.producerCtx)
		})
		t.unregister = func() { interfaceMonitor.UnregisterCallback(interfaceCallback) }
	} else {
		interfaceFinder := t.networkManager.InterfaceFinder()
		if bound, err := interfaceFinder.ByName(t.interfaceName); err == nil && bound.Flags&net.FlagUp != 0 {
			t.bindInterface.Store(bound)
		}
		callback := interfaceFinder.RegisterInterfaceUpdateCallback(t.notifyBindInterfaceUpdate)
		t.unregister = func() { interfaceFinder.UnregisterInterfaceUpdateCallback(callback) }
	}
	t.producers.Go(func() {
		err := t.fetch(t.producerCtx)
		if err != nil {
			if errors.Is(err, errInterfaceIsCellular) && t.optional {
				t.logger.Debug(E.Cause(errInterfaceIsCellular, "dhcp: fetch DNS servers"))
			} else {
				t.logger.Error(E.Cause(err, "dhcp: fetch DNS servers"))
			}
		}
	})
	if t.work.Sealed() {
		return lifecycle.ErrStopped
	}
	return scope.Context().Err()
}

func (t *Transport) Reset() {
	t.initRuntime()
	_, done, err := t.work.Operation(context.Background(), t.runtimeResource)
	if err != nil {
		return
	}
	defer done()
	if err := t.refreshAccess.Acquire(t.operationCtx, 1); err != nil {
		return
	}
	defer t.refreshAccess.Release(1)
	state := t.savedState.Load()
	if state == nil {
		return
	}
	t.storeState(&transportState{
		search:  state.search,
		servers: state.servers,
	})
	if state.serverScope != nil {
		t.serverScopes.Retire(state.serverScope)
	}
}

func (t *Transport) ServerAddresses() []netip.Addr {
	t.initRuntime()
	_, done, err := t.work.Operation(context.Background(), t.runtimeResource)
	if err != nil {
		return nil
	}
	defer done()
	state := t.loadState()
	if state == nil {
		return nil
	}
	return common.Map(state.servers, func(it M.Socksaddr) netip.Addr {
		return it.Addr
	})
}

func (t *Transport) SearchDomains() []string {
	t.initRuntime()
	_, done, err := t.work.Operation(context.Background(), t.runtimeResource)
	if err != nil {
		return nil
	}
	defer done()
	state := t.loadState()
	if state == nil {
		return nil
	}
	return append([]string(nil), state.search...)
}

func (t *Transport) Environment() []string {
	t.initRuntime()
	_, done, err := t.work.Operation(context.Background(), t.runtimeResource)
	if err != nil {
		return nil
	}
	defer done()
	state := t.savedState.Load()
	if state == nil {
		return nil
	}
	environment := make([]string, 0, len(state.servers)+len(state.search))
	for _, server := range state.servers {
		environment = append(environment, server.String())
	}
	return append(environment, state.search...)
}

func (t *Transport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	done := make(chan struct{})
	var (
		response *mDNS.Msg
		err      error
	)
	t.ExchangeAsync(ctx, message, func(callbackResponse *mDNS.Msg, callbackErr error) {
		response = callbackResponse
		err = callbackErr
		close(done)
	})
	<-done
	return response, err
}

func (t *Transport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {
	t.initRuntime()
	ctx, releaseCall, err := t.work.Operation(ctx, t.runtimeResource)
	if err != nil {
		callback(nil, err)
		return
	}
	defer releaseCall()
	ctx, releaseCallback, err := t.work.Operation(ctx, t.runtimeResource)
	if err != nil {
		callback(nil, err)
		return
	}
	ctx, unlink := lifecycle.LinkCancellation(ctx, t.operationCtx)
	originalCallback := callback
	var called atomic.Bool
	callback = func(response *mDNS.Msg, err error) {
		if !called.CompareAndSwap(false, true) {
			return
		}
		defer releaseCallback()
		defer unlink()
		originalCallback(response, err)
	}
	state := t.savedState.Load()
	if state == nil || state.lastError != nil || len(state.serverTransports) == 0 {
		go t.exchangeCold(ctx, message, callback)
		return
	}
	if time.Since(state.updatedAt) >= C.DHCPTTL {
		t.startRefresh()
	}
	t.exchangeWithTransports(ctx, message, state, callback)
}

func (t *Transport) exchangeCold(ctx context.Context, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {
	err := t.fetch(ctx)
	if err != nil {
		callback(nil, E.Cause(err, "dhcp: fetch DNS servers"))
		return
	}
	state := t.savedState.Load()
	if state == nil || len(state.serverTransports) == 0 {
		callback(nil, E.New("dhcp: empty DNS servers from response"))
		return
	}
	t.exchangeWithTransports(ctx, message, state, callback)
}

func (t *Transport) Fetch() []M.Socksaddr {
	t.initRuntime()
	_, done, err := t.work.Operation(context.Background(), t.runtimeResource)
	if err != nil {
		return nil
	}
	defer done()
	state := t.loadState()
	if state == nil {
		return nil
	}
	return append([]M.Socksaddr(nil), state.servers...)
}

func (t *Transport) loadState() *transportState {
	state := t.savedState.Load()
	if state == nil || state.lastError != nil {
		return nil
	}
	if time.Since(state.updatedAt) >= C.DHCPTTL {
		t.startRefresh()
	}
	return state
}

func (t *Transport) fetch(ctx context.Context) error {
	state := t.savedState.Load()
	if state != nil {
		if state.lastError != nil {
			if time.Since(state.updatedAt) < C.DHCPTimeout {
				return state.lastError
			}
		} else if time.Since(state.updatedAt) < C.DHCPTTL {
			return nil
		}
	}
	if err := t.refreshAccess.Acquire(ctx, 1); err != nil {
		return err
	}
	defer t.refreshAccess.Release(1)
	state = t.savedState.Load()
	if state != nil {
		if state.lastError != nil {
			if time.Since(state.updatedAt) < C.DHCPTimeout {
				return state.lastError
			}
		} else if time.Since(state.updatedAt) < C.DHCPTTL {
			return nil
		}
	}
	return t.updateServersLocked(ctx)
}

func (t *Transport) startRefresh() {
	state := t.savedState.Load()
	if state != nil && time.Since(state.updatedAt) < C.DHCPTTL {
		return
	}
	t.requestRefresh()
}

func (t *Transport) requestRefresh() {
	t.refresh.Request(&t.producers, t.producerCtx, 0, t.serverScopes.WaitReady, func(ctx context.Context) bool {
		if err := t.refreshAccess.Acquire(ctx, 1); err != nil {
			return false
		}
		err := t.updateServersLocked(ctx)
		t.refreshAccess.Release(1)
		if errors.Is(err, lifecycle.ErrSocketCohortBusy) {
			return true
		}
		if err != nil && ctx.Err() == nil {
			if errors.Is(err, errInterfaceIsCellular) && t.optional {
				t.logger.Debug(E.Cause(err, "dhcp: refresh DNS servers"))
			} else {
				t.logger.Error(E.Cause(err, "dhcp: refresh DNS servers"))
			}
		}
		return false
	})
}

func (t *Transport) fetchInterface() (*control.Interface, error) {
	if t.interfaceName == "" {
		if t.networkManager.InterfaceMonitor() == nil {
			return nil, E.New("missing monitor for auto DHCP, set route.auto_detect_interface")
		}
		if t.platformInterface != nil && t.platformInterface.UsePlatformNetworkInterfaces() {
			defaultInterface := t.networkManager.DefaultNetworkInterface()
			if defaultInterface == nil {
				return nil, E.New("missing default interface")
			}
			if defaultInterface.Type == C.InterfaceTypeCellular {
				return nil, errInterfaceIsCellular
			}
			return &defaultInterface.Interface, nil
		} else {
			defaultInterface := t.networkManager.InterfaceMonitor().DefaultInterface()
			if defaultInterface == nil {
				return nil, E.New("missing default interface")
			}
			return defaultInterface, nil
		}
	} else {
		iface, err := t.networkManager.InterfaceFinder().ByName(t.interfaceName)
		if err != nil {
			return nil, err
		}
		if iface.Flags&net.FlagUp == 0 {
			return nil, E.New("interface ", t.interfaceName, " is down")
		}
		return iface, nil
	}
}

func (t *Transport) updateServersLocked(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	iface, err := t.fetchInterface()
	if err != nil {
		t.storeFailureLocked(err)
		return E.Cause(err, "prepare interface")
	}
	t.logger.Info("dhcp: query DNS servers on ", iface.Name)
	fetchCtx, cancel := context.WithTimeout(ctx, C.DHCPTimeout)
	err = t.fetchServers0(fetchCtx, iface)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return err
		}
		if errors.Is(err, lifecycle.ErrSocketCohortBusy) {
			t.requestRefresh()
			return err
		}
		t.storeFailureLocked(err)
		return err
	}
	state := t.savedState.Load()
	if state == nil || len(state.servers) == 0 {
		err = E.New("dhcp: empty DNS servers response")
		t.storeFailureLocked(err)
		return err
	}
	return nil
}

func (t *Transport) storeFailureLocked(err error) {
	newState := &transportState{
		updatedAt: time.Now(),
		lastError: err,
	}
	previousState := t.savedState.Load()
	if previousState != nil {
		newState.search = previousState.search
		newState.servers = previousState.servers
		newState.serverTransports = previousState.serverTransports
		newState.serverScope = previousState.serverScope
	}
	t.storeState(newState)
}

func (t *Transport) notifyBindInterfaceUpdate(interfaces []control.Interface) {
	var next *control.Interface
	for _, candidate := range interfaces {
		if candidate.Name == t.interfaceName && candidate.Flags&net.FlagUp != 0 {
			next = &candidate
			break
		}
	}
	if tun.InterfaceChanged(t.bindInterface.Swap(next), next) {
		t.requestRefresh()
	}
}

func (t *Transport) interfaceUpdated(context.Context) {
	// The worker reads the latest interface after any prior cohort retires;
	// copied monitor callbacks cannot restart a sealed producer.
	t.requestRefresh()
}

// listenDiscoveryPacket is replaced by completion-barrier tests.
var listenDiscoveryPacket = (*net.ListenConfig).ListenPacket

func (t *Transport) fetchServers0(ctx context.Context, iface *control.Interface) error {
	var listener net.ListenConfig
	listener.Control = control.Append(listener.Control, control.BindToInterface(t.networkManager.InterfaceFinder(), iface.Name, iface.Index))
	listener.Control = control.Append(listener.Control, control.ReuseAddr())
	listenAddr := "0.0.0.0:68"
	if runtime.GOOS == "linux" || runtime.GOOS == "android" {
		listenAddr = "255.255.255.255:68"
	}
	var (
		packetConn net.PacketConn
		err        error
	)
	for range 5 {
		packetConn, err = listenDiscoveryPacket(&listener, ctx, "udp4", listenAddr)
		if err == nil || !errors.Is(err, syscall.EADDRINUSE) {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	if err != nil {
		return err
	}
	packetConn = &ownedDiscoveryPacket{PacketConn: packetConn, errors: &t.discoveryErrors}
	defer packetConn.Close()
	closeDone := make(chan struct{})
	stopClose := context.AfterFunc(ctx, func() { defer close(closeDone); _ = packetConn.Close() })
	defer func() {
		if !stopClose() {
			<-closeDone
		}
	}()

	discovery, err := dhcpv4.NewDiscovery(iface.HardwareAddr, dhcpv4.WithBroadcast(true), dhcpv4.WithRequestedOptions(
		dhcpv4.OptionDomainName,
		dhcpv4.OptionDomainNameServer,
		dhcpv4.OptionDNSDomainSearchList,
	))
	if err != nil {
		return err
	}

	_, err = packetConn.WriteTo(discovery.ToBytes(), &net.UDPAddr{IP: net.IPv4bcast, Port: 67})
	if err != nil {
		return err
	}

	return t.fetchServersResponse(ctx, iface, packetConn, discovery.TransactionID)
}

func (t *Transport) fetchServersResponse(ctx context.Context, iface *control.Interface, packetConn net.PacketConn, transactionID dhcpv4.TransactionID) error {
	buffer := buf.NewSize(dhcpv4.MaxMessageSize)
	defer buffer.Release()

	for {
		buffer.Reset()
		_, _, err := buffer.ReadPacketFrom(packetConn)
		if err != nil {
			if errors.Is(err, io.ErrShortBuffer) {
				continue
			}
			return err
		}

		dhcpPacket, err := dhcpv4.FromBytes(buffer.Bytes())
		if err != nil {
			t.logger.Trace("dhcp: parse DHCP response: ", err)
			return err
		}

		if dhcpPacket.MessageType() != dhcpv4.MessageTypeOffer {
			t.logger.Trace("dhcp: expected OFFER response, but got ", dhcpPacket.MessageType())
			continue
		}

		if dhcpPacket.TransactionID != transactionID {
			t.logger.Trace("dhcp: expected transaction ID ", transactionID, ", but got ", dhcpPacket.TransactionID)
			continue
		}

		if err := ctx.Err(); err != nil {
			return err
		}
		return t.recreateServersLocked(iface, dhcpPacket)
	}
}

func (t *Transport) recreateServersLocked(iface *control.Interface, dhcpPacket *dhcpv4.DHCPv4) error {
	previousState := t.savedState.Load()
	newState := &transportState{updatedAt: time.Now()}
	if previousState != nil {
		newState.search = previousState.search
	}
	searchList := dhcpPacket.DomainSearch()
	if searchList != nil && len(searchList.Labels) > 0 {
		newState.search = common.Filter(common.Map(searchList.Labels, mDNS.Fqdn), func(it string) bool {
			return it != "."
		})
	} else if dhcpPacket.DomainName() != "" {
		domainName := mDNS.Fqdn(dhcpPacket.DomainName())
		if domainName != "." {
			newState.search = []string{domainName}
		}
	}
	newState.servers = common.Map(dhcpPacket.DNS(), func(it net.IP) M.Socksaddr {
		return M.SocksaddrFrom(M.AddrFromIP(it), 53)
	})
	serversUnchanged := previousState != nil && slices.Equal(previousState.servers, newState.servers)
	if len(newState.servers) > 0 && !serversUnchanged {
		t.logger.Info("dhcp: updated DNS servers from ", iface.Name, ": [", strings.Join(common.Map(newState.servers, M.Socksaddr.String), ","), "], search: [", strings.Join(newState.search, ","), "]")
	}
	if serversUnchanged && previousState.serverTransports != nil {
		newState.serverTransports = previousState.serverTransports
		newState.serverScope = previousState.serverScope
		t.storeState(newState)
		return nil
	}
	serverScope, err := t.serverScopes.New(t.operationCtx, t.logger)
	if err != nil {
		return err
	}
	serverTransports := make([]adapter.DNSTransport, 0, len(newState.servers))
	for _, serverAddr := range newState.servers {
		serverTransport := transport.NewUDPRaw(t.logger, dns.NewTransportAdapter(C.DNSTypeUDP, "", nil), t.dialer, serverAddr)
		err := serverTransport.Start(adapter.StartStateStart, serverScope)
		if err != nil {
			t.serverScopes.Retire(serverScope)
			return E.Cause(err, "initialize transport for ", serverAddr)
		}
		serverTransports = append(serverTransports, serverTransport)
	}
	newState.serverTransports = serverTransports
	newState.serverScope = serverScope
	t.storeState(newState)
	if previousState != nil && previousState.serverScope != nil {
		t.serverScopes.Retire(previousState.serverScope)
	}
	return nil
}

func (t *Transport) initRuntime() {
	t.runtimeOnce.Do(func() {
		ctx := t.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		t.runtimeResource, _ = adapter.RuntimeResourceSourceFromContext(ctx)
		t.refreshAccess = semaphore.NewWeighted(1)
		t.operationCtx, t.operationCancel = context.WithCancel(ctx)
		t.producerCtx, t.producerCancel = context.WithCancel(t.operationCtx)
	})
}

func (t *Transport) StopRuntimeProducers() {
	t.initRuntime()
	t.producers.Seal()
	t.producerCancel()
}

func (t *Transport) StopRuntimeOperations() {
	t.initRuntime()
	t.work.Seal()
	t.operationCancel()
	t.StopRuntimeProducers()
}

func (t *Transport) close() error {
	t.closeOnce.Do(func() {
		t.StopRuntimeOperations()
		t.work.Wait() // includes Start, cold discovery and final user callbacks
		if t.unregister != nil {
			t.unregister()
		}
		t.producers.Wait() // copied monitor callbacks cannot admit after Seal
		t.savedState.Store(nil)
		t.closeErr = errors.Join(t.serverScopes.Close(), t.discoveryErrors.result())
	})
	return t.closeErr
}
