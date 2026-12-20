package wireguard

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/kernelports"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/wireguard-go/device"
	wgTun "github.com/sagernet/wireguard-go/tun"
)

var _ Device = (*systemDevice)(nil)

type systemDevice struct {
	options      DeviceOptions
	dialer       N.Dialer
	device       tun.Tun
	ports        atomic.Pointer[kernelports.Pool]
	batchDevice  tun.LinuxTUN
	readBuffers  [][]byte
	readSizes    []int
	events       chan wgTun.Event
	closeOnce    sync.Once
	closeDone    chan struct{}
	closeErr     error
	inet4Address netip.Addr
	inet6Address netip.Addr
	releaseName  func()
}

func newSystemDevice(options DeviceOptions) (*systemDevice, error) {
	var releaseName func()
	options.Name, releaseName = tun.ReserveInterfaceName(options.Name, "wg")
	inet4Address, inet6Address := deviceAddresses(options.Address)
	return &systemDevice{
		closeDone:    make(chan struct{}),
		options:      options,
		dialer:       options.CreateDialer(options.Name),
		events:       make(chan wgTun.Event, 1),
		inet4Address: inet4Address,
		inet6Address: inet6Address,
		releaseName:  releaseName,
	}, nil
}

func (w *systemDevice) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return w.dialer.DialContext(ctx, network, destination)
}

func (w *systemDevice) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return w.dialer.ListenPacket(ctx, destination)
}

func (w *systemDevice) Inet4Address() netip.Addr {
	return w.inet4Address
}

func (w *systemDevice) Inet6Address() netip.Addr {
	return w.inet6Address
}

func (w *systemDevice) SetDevice(device *device.Device, peers []*device.Peer) {
}

func (w *systemDevice) UpstreamPort() any {
	ports := w.ports.Load()
	if ports == nil {
		return nil
	}
	return ports
}

func (w *systemDevice) Start() error {
	networkManager := service.FromContext[adapter.NetworkManager](w.options.Context)
	tunOptions := tun.Options{
		Name: w.options.Name,
		Inet4Address: common.Filter(w.options.Address, func(it netip.Prefix) bool {
			return it.Addr().Is4()
		}),
		Inet6Address: common.Filter(w.options.Address, func(it netip.Prefix) bool {
			return it.Addr().Is6()
		}),
		MTU:                 w.options.MTU,
		GSO:                 true,
		InterfaceScope:      true,
		EXP_ExclusiveDevice: w.options.ExclusiveDevice,
		DNSMode:             tun.DNSModeDisabled,
		Inet4RouteAddress: common.Filter(w.options.AllowedAddress, func(it netip.Prefix) bool {
			return it.Addr().Is4()
		}),
		Inet6RouteAddress: common.Filter(w.options.AllowedAddress, func(it netip.Prefix) bool { return it.Addr().Is6() }),
		InterfaceMonitor:  networkManager.InterfaceMonitor(),
		InterfaceFinder:   networkManager.InterfaceFinder(),
		Logger:            w.options.Logger,
	}
	// works with Linux, macOS with IFSCOPE routes, not tested on Windows
	if runtime.GOOS == "darwin" {
		tunOptions.AutoRoute = true
	}
	tunInterface, err := tun.New(tunOptions)
	if err != nil {
		return err
	}
	err = tunInterface.Start()
	if err == nil && w.options.ExclusiveDevice {
		// A same-name handoff has a new ifindex. The bound dialer must
		// observe it before the candidate starts accepting connections.
		if updateErr := networkManager.UpdateInterfaces(); updateErr != nil {
			err = E.Cause(updateErr, "refresh WireGuard interface")
		}
	}
	if err != nil {
		if closeErr := tunInterface.Close(); closeErr != nil {
			return tls.NewRuntimeCleanupError(E.Errors(err, closeErr))
		}
		return err
	}
	ports, err := kernelports.New()
	if err != nil {
		w.options.Logger.Warn(E.Cause(err, "reserve selector ports"))
	} else {
		w.ports.Store(ports)
	}
	w.options.Logger.Info("started at ", w.options.Name)
	w.device = tunInterface
	batchTUN, isBatchTUN := tunInterface.(tun.LinuxTUN)
	if isBatchTUN && batchTUN.BatchSize() > 1 {
		w.batchDevice = batchTUN
	}
	w.events <- wgTun.EventUp
	return nil
}

func (w *systemDevice) File() *os.File {
	return nil
}

func (w *systemDevice) Read(slab []byte, packets []wgTun.ReadPacket) (int, error) {
	if w.batchDevice == nil {
		n, err := w.device.Read(slab[wgTun.ReadPacketSpacing-tun.PacketOffset : len(slab)-wgTun.ReadPacketSpacing])
		if err != nil {
			return 0, err
		}
		if n < tun.PacketOffset {
			return 0, io.ErrUnexpectedEOF
		}
		packets[0] = wgTun.ReadPacket{Offset: wgTun.ReadPacketSpacing, Size: n - tun.PacketOffset}
		return 1, nil
	}
	stride := wgTun.ReadPacketSpacing + int(w.options.MTU)
	batchSize := min(len(packets), (len(slab)-wgTun.ReadPacketSpacing)/stride)
	if cap(w.readBuffers) < batchSize {
		w.readBuffers = make([][]byte, batchSize)
		w.readSizes = make([]int, batchSize)
	}
	buffers := w.readBuffers[:batchSize]
	for i := range buffers {
		buffers[i] = slab[i*stride : (i+1)*stride]
	}
	count, err := w.batchDevice.BatchRead(buffers, wgTun.ReadPacketSpacing, w.readSizes[:batchSize])
	for i := range count {
		packets[i] = wgTun.ReadPacket{Offset: i*stride + wgTun.ReadPacketSpacing, Size: w.readSizes[i]}
	}
	return count, err
}

func (w *systemDevice) Write(bufs [][]byte, offset int) (count int, err error) {
	if w.batchDevice != nil {
		return w.batchDevice.BatchWrite(bufs, offset)
	} else {
		for _, packet := range bufs {
			if tun.PacketOffset > 0 {
				clear(packet[offset-tun.PacketOffset : offset])
				tun.PacketFillHeader(packet[offset-tun.PacketOffset:], tun.PacketIPVersion(packet[offset:]))
			}
			_, err = w.device.Write(packet[offset-tun.PacketOffset:])
			if err != nil {
				return
			}
		}
	}
	// WireGuard will not read count
	return
}

func (w *systemDevice) Flush() error {
	return nil
}

func (w *systemDevice) MTU() (int, error) {
	return int(w.options.MTU), nil
}

func (w *systemDevice) Name() (string, error) {
	return w.options.Name, nil
}

func (w *systemDevice) Events() <-chan wgTun.Event {
	return w.events
}

func (w *systemDevice) Close() error {
	w.closeOnce.Do(func() {
		w.closeErr = E.New("device shutdown did not complete")
		defer close(w.closeDone)
		close(w.events)
		var closeErr error
		if w.device != nil {
			closeErr = w.device.Close()
		}
		ports := w.ports.Load()
		if ports != nil {
			closeErr = E.Errors(closeErr, ports.Close())
		}
		w.closeErr = closeErr
		w.releaseName()
	})
	return w.closeErr
}

func (w *systemDevice) BatchSize() int {
	if w.batchDevice != nil {
		return w.batchDevice.BatchSize()
	}
	return 1
}

// A plain system device has no embedded TUN flow dispatcher. Its existing
// synchronous Close result is observable; this does not certify native callbacks.
func (w *systemDevice) WaitDetached(ctx context.Context) error {
	select {
	case <-w.closeDone:
		return w.closeErr
	case <-ctx.Done():
		return ctx.Err()
	}
}
