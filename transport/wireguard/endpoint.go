package wireguard

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/service/powerreport"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
	"github.com/sagernet/wireguard-go/conn"
	"github.com/sagernet/wireguard-go/device"

	"go4.org/netipx"
)

type Endpoint struct {
	runtime        *endpointRuntime
	options        EndpointOptions
	peers          []peerConfig
	ipcConf        string
	allowedAddress []netip.Prefix
	tunDevice      Device
	returnDevice   *returnDeviceWrapper
	device         atomic.Pointer[device.Device]
	allowedIPs     *device.AllowedIPs
	egressPool     *tun.UDPEgressPool
	pause          pause.Manager
	pauseCallback  *list.Element[pause.Callback]
	stateAccess    sync.Mutex
	suspended      atomic.Bool
	networkPaused  bool
	probeReopenAt  time.Time // protected by stateAccess
	probe          atomic.Pointer[probeActivation]
	returnAttached bool // protected by stateAccess
	closeOnce      sync.Once
	closeDone      chan struct{}
	closeErr       error
}

func NewEndpoint(options EndpointOptions) (*Endpoint, error) {
	if options.PrivateKey == "" {
		return nil, E.New("missing private key")
	}
	privateKey, err := privateKeyHex(options.PrivateKey)
	if err != nil {
		return nil, E.Cause(err, "decode private key")
	}
	ipcConf := "private_key=" + privateKey
	if options.ListenPort != 0 {
		ipcConf += "\nlisten_port=" + F.ToString(options.ListenPort)
	}
	var peers []peerConfig
	for peerIndex, rawPeer := range options.Peers {
		peer := peerConfig{
			allowedIPs: rawPeer.AllowedIPs,
			keepalive:  rawPeer.PersistentKeepaliveInterval,
		}
		if rawPeer.Endpoint.Addr.IsValid() {
			peer.endpoint = rawPeer.Endpoint.AddrPort()
		} else if rawPeer.Endpoint.IsDomain() {
			peer.destination = rawPeer.Endpoint
		}
		peer.publicKey, err = ParsePeerPublicKey(rawPeer.PublicKey)
		if err != nil {
			return nil, E.Cause(err, "peer ", peerIndex)
		}
		if rawPeer.PreSharedKey != "" {
			preSharedKeyBytes, err := base64.StdEncoding.DecodeString(rawPeer.PreSharedKey)
			if err != nil {
				return nil, E.Cause(err, "decode pre shared key for peer ", peerIndex)
			}
			peer.preSharedKeyHex = hex.EncodeToString(preSharedKeyBytes)
		}
		if len(rawPeer.AllowedIPs) == 0 {
			return nil, E.New("missing allowed ips for peer ", peerIndex)
		}
		if len(rawPeer.Reserved) > 0 {
			if len(rawPeer.Reserved) != 3 {
				return nil, E.New("invalid reserved value for peer ", peerIndex, ", required 3 bytes, got ", len(rawPeer.Reserved))
			}
			copy(peer.reserved[:], rawPeer.Reserved[:])
		}
		peers = append(peers, peer)
	}
	var allowedPrefixBuilder netipx.IPSetBuilder
	for _, peer := range options.Peers {
		for _, prefix := range peer.AllowedIPs {
			allowedPrefixBuilder.AddPrefix(prefix)
		}
	}
	allowedIPSet, err := allowedPrefixBuilder.IPSet()
	if err != nil {
		return nil, err
	}
	allowedAddresses := allowedIPSet.Prefixes()
	if options.MTU == 0 {
		options.MTU = 1408
	}
	options.StartSuspended = options.StartSuspended && !options.System && options.ListenPort == 0
	endpoint := &Endpoint{
		closeDone:      make(chan struct{}),
		options:        options,
		peers:          peers,
		ipcConf:        ipcConf,
		allowedAddress: allowedAddresses,
	}
	endpoint.suspended.Store(options.StartSuspended)
	if adapter.IsRuntimePreparation(options.Context) {
		if err := endpoint.initializeRuntime(); err != nil {
			return nil, err
		}
	}
	return endpoint, nil
}

func privateKeyHex(encoded string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// SharesPrivateIdentity uses the same clamping and zero-key semantics as
// wireguard-go's private_key configuration.
func SharesPrivateIdentity(before, after string) bool {
	beforeHex, err := privateKeyHex(before)
	if err != nil {
		return false
	}
	afterHex, err := privateKeyHex(after)
	if err != nil {
		return false
	}
	var beforeKey, afterKey device.NoisePrivateKey
	return beforeKey.FromMaybeZeroHex(beforeHex) == nil && !beforeKey.IsZero() &&
		afterKey.FromMaybeZeroHex(afterHex) == nil && beforeKey.Equals(afterKey)
}

func ParsePeerPublicKey(encoded string) (device.NoisePublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return device.NoisePublicKey{}, E.Cause(err, "decode public key")
	}
	if len(raw) != device.NoisePublicKeySize {
		return device.NoisePublicKey{}, E.New("invalid public key, required ", device.NoisePublicKeySize, " bytes, got ", len(raw))
	}
	return device.NoisePublicKey(raw), nil
}

func (e *Endpoint) Initialize(memoryPressure func() tun.MemoryPressure) error {
	options := e.options
	deviceOptions := DeviceOptions{
		Context:         options.Context,
		Logger:          options.Logger,
		System:          options.System,
		ExclusiveDevice: options.ExclusiveDevice,
		StartSuspended:  options.StartSuspended,
		Handler:         options.Handler,
		UDPTimeout:      options.UDPTimeout,
		ICMPTimeout:     options.ICMPTimeout,
		UDPMapping:      options.UDPMapping,
		UDPFiltering:    options.UDPFiltering,
		UDPNATMax:       options.UDPNATMax,
		InterfaceFinder: options.InterfaceFinder,
		MemoryPressure:  memoryPressure,
		CreateDialer:    options.CreateDialer,
		Name:            options.Name,
		MTU:             options.MTU,
		Address:         options.Address,
		AllowedAddress:  e.allowedAddress,
	}
	tunDevice, err := NewDevice(deviceOptions)
	if err != nil {
		return E.Cause(err, "create WireGuard device")
	}
	e.tunDevice = tunDevice
	e.returnDevice = &returnDeviceWrapper{Device: tunDevice}
	return nil
}

func (e *Endpoint) Start(postStart bool) error {
	hasDomainPeer := common.Any(e.peers, func(peer peerConfig) bool {
		return peer.destination.IsDomain()
	})
	if postStart != hasDomainPeer {
		return nil
	}
	var bind conn.Bind
	udpListener, isUDPListener := common.Cast[dialer.UDPListener](e.options.Dialer)
	if isUDPListener {
		listenerControl, egressEnabled := udpListener.UDPListenerControl()
		standardBind := conn.NewStdNetBind(listenerControl).(*conn.StdNetBind)
		if e.options.ListenPort == 0 && len(e.peers) == 1 && e.peers[0].endpoint.IsValid() {
			standardBind.SetSinglePeerMode()
		}
		if egressEnabled {
			egressPoolOptions := e.options.EgressPoolOptions
			egressPoolOptions.Control = listenerControl
			e.egressPool = tun.NewUDPEgressPool(egressPoolOptions)
			standardBind.SetEgressProvider(e.egressPool)
		}
		powerManager := service.FromContext[*powerreport.Manager](e.options.Context)
		if powerManager != nil {
			recorder := powerManager.Recorder()
			if recorder != nil {
				attribution := &powerreport.Attribution{Endpoint: e.options.Tag}
				counter := recorder.TrafficCounter(powerreport.TrafficEndpoint, e.options.Tag)
				standardBind.SetIOActivityFuncs(e.runtimeActivity(func(size int) {
					counter.CountIn(int64(size))
					recorder.Touch(powerreport.DirectionInbound, size, attribution)
				}), e.runtimeActivity(func(size int) {
					counter.CountOut(int64(size))
					recorder.Touch(powerreport.DirectionOutbound, size, attribution)
				}))
			}
		}
		bind = standardBind
		if e.runtime != nil {
			bind = &runtimeStandardBind{StdNetBind: standardBind, owner: e.runtime}
		}
	} else {
		var (
			isConnect   bool
			connectAddr netip.AddrPort
			reserved    [3]uint8
		)
		if len(e.peers) == 1 {
			reserved = e.peers[0].reserved
			if e.peers[0].endpoint.IsValid() {
				isConnect = true
				connectAddr = e.peers[0].endpoint
			}
		}
		clientBind := NewClientBind(e.options.Context, e.options.Logger, e.options.Dialer, isConnect, connectAddr, reserved)
		if e.options.StartSuspended {
			clientBind.openContext = e.activationContext
		}
		bind = clientBind
		if e.runtime != nil {
			bind = &runtimeClientBind{ClientBind: clientBind, owner: e.runtime}
		}
	}
	if isUDPListener || len(e.peers) > 1 {
		for _, peer := range e.peers {
			if peer.endpoint.IsValid() && peer.reserved != [3]uint8{} {
				bind.SetReservedForEndpoint(peer.endpoint, peer.reserved)
			}
		}
	}
	err := e.tunDevice.Start()
	if err != nil {
		return err
	}
	logger := &device.Logger{
		Verbosef: func(format string, args ...any) {
			e.options.Logger.Debug(fmt.Sprintf(strings.ToLower(format), args...))
		},
		Errorf: func(format string, args ...any) {
			e.options.Logger.Error(fmt.Sprintf(strings.ToLower(format), args...))
		},
	}
	wgDevice := device.NewDevice(e.options.Context, e.returnDevice, bind, logger, e.options.Workers)
	if e.options.StartSuspended {
		wgDevice.SetSessionStateFunc(func(_ device.NoisePublicKey, state device.PeerSessionState) {
			if probe := e.probe.Load(); state == device.PeerSessionEstablished && probe != nil &&
				probe.device == wgDevice && probe.path.phase.Load() <= probeBorrowed {
				probe.recordHandshake()
			}
		})
	}
	domainPeers := make(map[device.NoisePublicKey]*peerConfig)
	for peerIndex, peer := range e.peers {
		if peer.destination.IsDomain() {
			domainPeers[peer.publicKey] = &e.peers[peerIndex]
		}
	}
	if len(domainPeers) > 0 {
		wgDevice.SetEndpointResolverFunc(func(publicKey device.NoisePublicKey) ([]conn.Endpoint, error) {
			peer, found := domainPeers[publicKey]
			if !found {
				return nil, nil
			}
			addresses, lookupErr := e.options.ResolvePeer(e.activationContext(), peer.destination.Fqdn)
			if lookupErr != nil {
				return nil, lookupErr
			}
			endpoints := make([]conn.Endpoint, 0, len(addresses))
			for _, address := range addresses {
				destination := netip.AddrPortFrom(address, peer.destination.Port)
				if peer.reserved != ([3]uint8{}) {
					bind.SetReservedForEndpoint(destination, peer.reserved)
				}
				endpoint, parseErr := bind.ParseEndpoint(destination.String())
				if parseErr != nil {
					return nil, parseErr
				}
				endpoints = append(endpoints, endpoint)
			}
			return endpoints, nil
		})
	}
	var ipcConf strings.Builder
	ipcConf.WriteString(e.ipcConf)
	for _, peer := range e.peers {
		ipcConf.WriteString(peer.GenerateIpcLines())
	}
	err = wgDevice.IpcSet(ipcConf.String())
	if err != nil {
		wgDevice.Close()
		return E.Cause(err, "setup wireguard")
	}
	wgPeers := make([]*device.Peer, 0, len(e.peers))
	for _, peer := range e.peers {
		wgPeer, loaded := wgDevice.LookupActivePeer(peer.publicKey)
		if loaded {
			wgPeers = append(wgPeers, wgPeer)
		}
	}
	e.tunDevice.SetDevice(wgDevice, wgPeers)
	e.device.Store(wgDevice)
	e.pause = service.FromContext[pause.Manager](e.options.Context)
	if e.pause != nil {
		if e.runtime != nil {
			e.runtime.startPause(e)
		}
		e.pauseCallback = e.pause.RegisterCallback(e.onPauseUpdated)
		if e.options.StartSuspended {
			e.stateAccess.Lock()
			e.networkPaused = e.pause.IsNetworkPaused()
			e.stateAccess.Unlock()
		}
	}
	e.allowedIPs = wgDevice.AllowedIPs()
	return nil
}

func (e *Endpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if !destination.Addr.IsValid() {
		return nil, E.Cause(os.ErrInvalid, "invalid non-IP destination")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	release, err := e.acquireFlow(ctx, false)
	if err != nil {
		return nil, err
	}
	connection, err := e.tunDevice.DialContext(ctx, network, destination)
	if release != nil {
		if err != nil || connection == nil {
			release()
		} else {
			connection = outbound.WrapRuntimeConn(context.Background(), release, connection)
		}
	}
	return connection, err
}

func (e *Endpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if !destination.Addr.IsValid() {
		return nil, E.Cause(os.ErrInvalid, "invalid non-IP destination")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	release, err := e.acquireFlow(ctx, false)
	if err != nil {
		return nil, err
	}
	connection, err := e.tunDevice.ListenPacket(ctx, destination)
	if release != nil {
		if err != nil || connection == nil {
			release()
		} else {
			connection = outbound.WrapRuntimePacketConn(context.Background(), release, connection)
		}
	}
	return connection, err
}

func (e *Endpoint) SetIdle(idle bool) {
	if err := e.lockState(e.options.Context, false, !idle); err != nil {
		return
	}
	wgDevice := e.device.Load()
	if wgDevice == nil {
		e.stateAccess.Unlock()
		return
	}
	if probe := e.probe.Load(); probe != nil {
		if !idle {
			probe.promote()
		} else if probe.path.phase.Load() != probePromoted {
			// A reference refresh does not withdraw a live scoped demand.
			e.stateAccess.Unlock()
			return
		} else {
			e.retireProbeLocked(probe, true)
			return
		}
	}
	defer e.stateAccess.Unlock()
	if !idle {
		if err := e.resumeLocked(wgDevice); err != nil {
			e.options.Logger.Error(err)
		}
		return
	}
	if !e.suspended.Load() {
		e.suspended.Store(true)
		wgDevice.Down()
	}
}

func (e *Endpoint) resume(ctx context.Context) error {
	if !e.suspended.Load() && e.probe.Load() == nil && !e.suspended.Load() {
		return nil
	}
	if err := e.lockState(ctx, false, true); err != nil {
		return err
	}
	defer e.stateAccess.Unlock()
	wgDevice := e.device.Load()
	if wgDevice == nil {
		return net.ErrClosed
	}
	if probe := e.probe.Load(); probe != nil {
		probe.promote()
	}
	return e.resumeLocked(wgDevice)
}

func (e *Endpoint) resumeLocked(wgDevice *device.Device) error {
	if !e.suspended.Load() {
		return nil
	}
	if !e.networkPaused {
		if err := wgDevice.Up(); err != nil {
			return E.Cause(err, "resume WireGuard")
		}
	}
	e.suspended.Store(false)
	return nil
}

// ShutdownRuntimeStack drains a managed userspace stack while keeping its
// native wireguard-go device and its incoming return path intact.
func (e *Endpoint) ShutdownRuntimeStack() error {
	if device, ok := e.tunDevice.(*stackDevice); ok {
		return device.closeStack()
	}
	return nil
}

func (e *Endpoint) Close() error {
	e.closeOnce.Do(func() {
		e.closeErr = E.New("device shutdown did not complete")
		defer close(e.closeDone)
		e.closeErr = e.close()
	})
	return e.closeErr
}

func (e *Endpoint) close() error {
	if e.runtime != nil {
		e.runtime.stop()
	}
	if e.pauseCallback != nil {
		e.pause.UnregisterCallback(e.pauseCallback)
		e.pauseCallback = nil
	}
	e.stateAccess.Lock()
	wgDevice := e.device.Swap(nil)
	probe := e.probe.Load()
	var wait <-chan struct{}
	if probe != nil {
		wait = probe.ready
		if probe.path.phase.Swap(probeRetiring) == probeRetiring {
			wait = probe.done
		}
		// Keep the cancelled activation visible to any resolver started as the
		// original native timers and workers are joining.
		e.suspended.Store(true)
		probe.cancel()
	}
	e.stateAccess.Unlock()
	if wait != nil {
		<-wait
	}
	// Native shutdown and its nested Device.Close run outside stateAccess:
	// copied packet callbacks may need resume, which takes that same guard.
	if wgDevice != nil {
		wgDevice.Down()
		wgDevice.Close()
	}
	if probe != nil {
		e.probe.CompareAndSwap(probe, nil)
	}
	var closeErr error
	if e.tunDevice != nil {
		closeErr = E.Errors(e.tunDevice.Close(), e.tunDevice.WaitDetached(context.Background()))
	}
	if e.runtime != nil {
		closeErr = E.Errors(closeErr, e.runtime.wait())
	}
	// Native bind.Close has already set port zero, waking receives. Terminal
	// pool disposal comes after every native rebind and pause worker returned;
	// otherwise a late Open can re-register the shared finder after unregister.
	if e.egressPool != nil {
		e.egressPool.Close()
		e.egressPool = nil
	}
	return closeErr
}

func (e *Endpoint) Lookup(address netip.Addr) *device.Peer {
	if e.allowedIPs == nil {
		return nil
	}
	return e.allowedIPs.LookupFromPacket(netip.Addr{}, address, nil)
}

func (e *Endpoint) BindUpdate() error {
	wgDevice := e.device.Load()
	if wgDevice == nil {
		return nil
	}
	return wgDevice.BindUpdate()
}

func (e *Endpoint) onPauseUpdated(event int) {
	if e.runtime != nil {
		e.runtime.notifyPause()
		return
	}
	switch event {
	case pause.EventNetworkPause, pause.EventNetworkWake:
		go func() {
			e.stateAccess.Lock()
			e.setNetworkPausedLocked(e.pause.IsNetworkPaused())
		}()
	}
}

func (e *Endpoint) setNetworkPaused(paused bool) {
	e.stateAccess.Lock()
	e.setNetworkPausedLocked(paused)
}

func (e *Endpoint) setNetworkPausedLocked(paused bool) {
	wgDevice := e.device.Load()
	if wgDevice == nil {
		e.stateAccess.Unlock()
		return
	}
	e.networkPaused = paused
	if probe := e.probe.Load(); probe != nil {
		phase := probe.path.phase.Load()
		if phase == probeOpening || phase == probeRetiring {
			if paused {
				probe.cancel()
			}
			e.stateAccess.Unlock()
			return
		}
		if paused {
			phase = probe.path.phase.Swap(probeRetiring)
			e.retireProbeLocked(probe, phase != probePromoted)
			return
		}
	}
	defer e.stateAccess.Unlock()
	if paused {
		wgDevice.Down()
	} else if !e.suspended.Load() {
		if err := wgDevice.Up(); err != nil {
			e.suspended.Store(true)
			e.options.Logger.Error(E.Cause(err, "resume WireGuard"))
		}
	}
}

type peerConfig struct {
	destination     M.Socksaddr
	endpoint        netip.AddrPort
	publicKey       device.NoisePublicKey
	preSharedKeyHex string
	allowedIPs      []netip.Prefix
	keepalive       uint16
	reserved        [3]uint8
}

func (c peerConfig) GenerateIpcLines() string {
	var ipcLines strings.Builder
	ipcLines.WriteString("\npublic_key=" + hex.EncodeToString(c.publicKey[:]))
	if c.endpoint.IsValid() {
		ipcLines.WriteString("\nendpoint=" + c.endpoint.String())
	}
	if c.preSharedKeyHex != "" {
		ipcLines.WriteString("\npreshared_key=" + c.preSharedKeyHex)
	}
	for _, allowedIP := range c.allowedIPs {
		ipcLines.WriteString("\nallowed_ip=" + allowedIP.String())
	}
	if c.keepalive > 0 {
		ipcLines.WriteString("\npersistent_keepalive_interval=" + F.ToString(c.keepalive))
	}
	return ipcLines.String()
}
