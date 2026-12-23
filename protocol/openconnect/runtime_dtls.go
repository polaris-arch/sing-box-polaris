package openconnect

import (
	"context"
	"errors"
	"net"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-openconnect"
)

func (e *Endpoint) keepConnection(keep bool) bool {
	if r := e.runtime; r != nil {
		r.clientAccess.Lock()
		defer r.clientAccess.Unlock()
		if r.suspended {
			return false
		}
		r.keepClient = keep
	}
	if keep {
		e.client.Resume()
	} else {
		e.client.Suspend()
	}
	return true
}

func (e *Endpoint) RuntimeFixedDTLSPort() uint16 {
	e = e.activePhysical()
	if e.clientOptions.NoUDP || e.runtime == nil || e.runtime.portReleased.Load() {
		return 0
	}
	return e.clientOptions.DTLSLocalPort
}

func (e *Endpoint) RuntimeCanHandoffDTLS(next option.OpenConnectEndpointOptions) bool {
	e = e.activePhysical()
	return !e.system && !next.System && e.flavor == openconnect.FlavorAnyConnect &&
		e.detour == "" && next.Detour == "" &&
		(next.Flavor == "" || next.Flavor == openconnect.FlavorAnyConnect) &&
		!next.NoUDP && next.DTLSLocalPort != 0 && next.DTLSLocalPort == e.RuntimeFixedDTLSPort() &&
		(e.clientOptions.Token == nil || e.clientOptions.Token.Mode != openconnect.TokenModeHOTP) &&
		(next.Token == nil || next.Token.Mode != openconnect.TokenModeHOTP)
}

// Suspend this one client and join its exact carriers. A gateway can keep the
// old DTLS association while CSTP is up, even after the local UDP socket closes.
// The returned compensation is only safe after the new owner has fully closed.
func (e *Endpoint) RuntimeSuspendForDTLSHandoff() (func(context.Context) error, error) {
	e = e.activePhysical()
	r := e.runtime
	if r == nil {
		return nil, errors.New("OpenConnect endpoint is not managed")
	}
	r.clientAccess.Lock()
	if r.suspended || r.portReleased.Load() {
		r.clientAccess.Unlock()
		return nil, errors.New("OpenConnect fixed DTLS owner is no longer active")
	}
	r.suspended = true
	previousTransport := e.client.ActiveTransport()
	e.client.Suspend()
	r.clientAccess.Unlock()

	r.mu.Lock()
	carriers, cancel := r.carriers, r.cancelIO
	r.mu.Unlock()
	cancel()
	if err := carriers.RuntimeCloseAndWait(); err != nil {
		return nil, err
	}
	return func(ctx context.Context) error {
		r.mu.Lock()
		if r.closing {
			r.mu.Unlock()
			return net.ErrClosed
		}
		r.resetCarriers()
		r.mu.Unlock()

		r.clientAccess.Lock()
		r.suspended = false
		keep := r.keepClient
		if keep {
			e.client.Resume()
		}
		r.clientAccess.Unlock()
		if keep && previousTransport == openconnect.TransportDTLS {
			return e.RuntimeWaitDTLS(ctx)
		}
		if keep && previousTransport != "" {
			waitCtx, cancel := context.WithTimeout(ctx, C.TCPTimeout)
			defer cancel()
			return e.client.WaitReady(waitCtx)
		}
		return nil
	}, nil
}

func (e *Endpoint) RuntimeMarkDTLSHandedOff() {
	e = e.activePhysical()
	e.runtime.portReleased.Store(true)
}

func (e *Endpoint) RuntimeWaitDTLS(ctx context.Context) error {
	waitCtx, cancel := context.WithTimeout(ctx, C.TCPTimeout)
	defer cancel()
	for {
		transportChanged := e.client.ActiveTransportUpdated()
		e.statusAccess.Lock()
		statusChanged, terminal := e.statusUpdated, e.terminalError
		e.statusAccess.Unlock()
		if err := e.waitClientReady(waitCtx); err != nil {
			return err
		}
		if terminal != "" {
			return errors.New("OpenConnect endpoint terminated before taking the fixed DTLS port")
		}
		if e.client.ActiveTransport() == openconnect.TransportDTLS && e.ready() {
			return nil
		}
		select {
		case <-waitCtx.Done():
			return waitCtx.Err()
		case <-transportChanged:
		case <-statusChanged:
		}
	}
}
