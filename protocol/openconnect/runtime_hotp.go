package openconnect

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-openconnect"
	"github.com/sagernet/sing/service"
)

type hotpCounterStore interface {
	ReserveOpenConnectHOTP([32]byte, uint64) (uint64, error)
}

type hotpReservation struct {
	store   hotpCounterStore
	key     [32]byte
	mu      sync.Mutex
	paused  chan struct{}
	retired bool
}

func (e *Endpoint) bindHOTPCounter(client *openconnect.Client) error {
	if e.clientOptions.Token == nil || e.clientOptions.Token.Mode != openconnect.TokenModeHOTP {
		return nil
	}
	store, ok := service.FromContext[adapter.CacheFile](e.loopContext).(hotpCounterStore)
	if !ok {
		return nil
	}
	// Older library builds keep their original authentication contract.
	setter, ok := any(client).(interface {
		SetHOTPCounterReservation(func(context.Context, uint64) (uint64, error)) ([32]byte, error)
	})
	if !ok {
		return nil
	}
	reservation := &hotpReservation{store: store}
	credential, err := setter.SetHOTPCounterReservation(reservation.reserve)
	if err != nil {
		return err
	}
	scope := credential[:]
	for _, name := range []string{e.clientOptions.Server, e.flavor, e.clientOptions.Username, e.clientOptions.AuthGroup} {
		scope = binary.BigEndian.AppendUint64(scope, uint64(len(name)))
		scope = append(scope, name...)
	}
	reservation.key = sha256.Sum256(scope)
	e.hotp = reservation
	return nil
}

func (r *hotpReservation) reserve(ctx context.Context, minimum uint64) (uint64, error) {
	for {
		r.mu.Lock()
		if r.retired {
			r.mu.Unlock()
			return 0, net.ErrClosed
		}
		if err := ctx.Err(); err != nil {
			r.mu.Unlock()
			return 0, err
		}
		wait := r.paused
		if wait == nil {
			counter, err := r.store.ReserveOpenConnectHOTP(r.key, minimum)
			r.mu.Unlock()
			return counter, err
		}
		r.mu.Unlock()
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-wait:
		}
	}
}

func (e *Endpoint) RuntimeCanHandoffHOTP(next option.OpenConnectEndpointOptions) bool {
	e = e.activePhysical()
	previous := e.clientOptions
	flavor := next.Flavor
	if flavor == "" {
		flavor = openconnect.FlavorAnyConnect
	}
	return e.runtime != nil && e.hotp != nil && !e.system && !next.System &&
		(next.NoUDP || next.DTLSLocalPort == 0) &&
		next.Server == previous.Server && flavor == e.flavor &&
		next.Username == previous.Username && next.AuthGroup == previous.AuthGroup &&
		next.Token != nil && next.Token.Mode == openconnect.TokenModeHOTP &&
		next.Token.Secret == previous.Token.Secret && materialPath(e.loopContext, next.Token.SecretPath) == previous.Token.SecretPath
}

// RuntimePauseHOTPHandoff stops issuing new codes to the old client. Its
// established data session stays available while the candidate authenticates.
func (e *Endpoint) RuntimePauseHOTPHandoff(next *Endpoint) (commit func(), rollback func(context.Context) error, err error) {
	e = e.activePhysical()
	current := e.hotp
	if current == nil || next.hotp == nil || current.key != next.hotp.key {
		return nil, nil, errors.New("OpenConnect HOTP credential changed during preparation")
	}
	current.mu.Lock()
	if current.retired || current.paused != nil {
		current.mu.Unlock()
		return nil, nil, errors.New("OpenConnect HOTP reservation is unavailable")
	}
	current.paused = make(chan struct{})
	current.mu.Unlock()
	finish := func(retired bool) {
		current.mu.Lock()
		defer current.mu.Unlock()
		current.retired = retired
		close(current.paused)
		current.paused = nil
	}
	return func() { finish(true) }, func(context.Context) error { finish(false); return nil }, nil
}

func (e *Endpoint) RuntimeWaitHOTP(ctx context.Context) error {
	waitCtx, cancel := context.WithTimeout(ctx, C.TCPTimeout)
	defer cancel()
	return e.client.WaitReady(waitCtx)
}
