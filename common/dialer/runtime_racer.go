package dialer

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// startRuntimeRacer reserves the caller and actual receiving closure BEFORE
// publishing a worker. A losing racer owns that reservation through connection
// cleanup. Panic has no trustworthy completion evidence, so its handles remain
// charged instead of allowing retirement to free a possibly live resource.
func startRuntimeRacer(ctx context.Context, source adapter.RuntimeResourceSource, run func(context.Context) error, failed func(error)) error {
	owned, release, err := adapter.AcquireRuntimeOperation(ctx, source)
	if err != nil {
		return err
	}
	go func() {
		completed := false
		defer func() {
			if recovered := recover(); recovered != nil {
				failed(fmt.Errorf("runtime dial racer completion unknown after panic: %v", recovered))
			}
			if completed {
				release()
			}
		}()
		if err := run(owned); err != nil {
			failed(fmt.Errorf("runtime dial racer cleanup incomplete: %v", err))
			return
		}
		completed = true
	}()
	return nil
}

func dialParallelAddresses(ctx context.Context, source adapter.RuntimeResourceSource, dialer N.Dialer, network string, destination M.Socksaddr, destinationAddresses []netip.Addr, fallbackDelay time.Duration) (net.Conn, error) {
	if len(destinationAddresses) == 0 {
		if !destination.IsIP() {
			panic("invalid usage")
		}
		destinationAddresses = []netip.Addr{destination.Addr}
	}

	preferIPv6 := destinationAddresses[0].Is6() && !destinationAddresses[0].Is4In6()
	if source == nil {
		if _, bound := adapter.RuntimeLeaseFromContext(ctx); !bound {
			return N.DialParallel(ctx, dialer, network, destination, destinationAddresses, preferIPv6, fallbackDelay)
		}
	}
	if fallbackDelay == 0 {
		fallbackDelay = N.DefaultFallbackDelay
	}

	returned := make(chan struct{})
	defer close(returned)

	addresses4 := common.Filter(destinationAddresses, func(address netip.Addr) bool {
		return address.Is4() || address.Is4In6()
	})
	addresses6 := common.Filter(destinationAddresses, func(address netip.Addr) bool {
		return address.Is6() && !address.Is4In6()
	})
	if len(addresses4) == 0 || len(addresses6) == 0 {
		return N.DialSerial(ctx, dialer, network, destination, destinationAddresses)
	}
	var primaries, fallbacks []netip.Addr
	if preferIPv6 {
		primaries = addresses6
		fallbacks = addresses4
	} else {
		primaries = addresses4
		fallbacks = addresses6
	}
	type dialResult struct {
		net.Conn
		error
		primary bool
		done    bool
	}
	results := make(chan dialResult) // unbuffered
	startRacer := func(ctx context.Context, primary bool) error {
		ras := primaries
		if !primary {
			ras = fallbacks
		}
		c, err := N.DialSerial(ctx, dialer, network, destination, ras)
		select {
		case results <- dialResult{Conn: c, error: err, primary: primary, done: true}:
		case <-returned:
			if c != nil {
				return c.Close()
			}
		}
		return nil
	}
	launchRacer := func(ctx context.Context, primary bool) error {
		return startRuntimeRacer(ctx, source, func(owned context.Context) error { return startRacer(owned, primary) }, func(err error) {
			select {
			case results <- dialResult{error: err, primary: primary, done: true}:
			case <-returned:
			}
		})
	}
	var primary, fallback dialResult
	primaryCtx, primaryCancel := context.WithCancel(ctx)
	defer primaryCancel()
	if err := launchRacer(primaryCtx, true); err != nil {
		return nil, err
	}
	fallbackTimer := time.NewTimer(fallbackDelay)
	defer fallbackTimer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-fallbackTimer.C:
			fallbackCtx, fallbackCancel := context.WithCancel(ctx)
			defer fallbackCancel()
			if err := launchRacer(fallbackCtx, false); err != nil {
				return nil, err
			}

		case res := <-results:
			if res.error == nil {
				return res.Conn, nil
			}
			if res.primary {
				primary = res
			} else {
				fallback = res
			}
			if primary.done && fallback.done {
				return nil, primary.error
			}
			if res.primary && fallbackTimer.Stop() {
				fallbackTimer.Reset(0)
			}
		}
	}
}
