package route

import (
	"context"
	"net/netip"
	"slices"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/process"
	N "github.com/sagernet/sing/common/network"
)

type processCacheKey struct {
	Network     string
	Source      netip.AddrPort
	Destination netip.AddrPort
	Level       process.FindLevel
}

type processCacheEntry struct {
	result *adapter.ConnectionOwner
	err    error
}

func (r *Router) findProcessInfoCached(ctx context.Context, network string, source netip.AddrPort, destination netip.AddrPort, level process.FindLevel) (*adapter.ConnectionOwner, error) {
	key := processCacheKey{
		Network:     network,
		Source:      source,
		Destination: destination,
		Level:       level,
	}
	if entry, ok := r.processCache.Get(key); ok {
		return entry.result, entry.err
	}
	result, err := process.FindProcessInfo(r.processSearcher, ctx, network, source, destination, level)
	r.processCache.Add(key, processCacheEntry{result: result, err: err})
	return result, err
}

// Native Linux resolves the current socket inode before consulting its path cache.
func (r *Router) recheckSocketOwner() bool {
	s, ok := r.processSearcher.(interface{ RecheckSocketOwner() bool })
	return ok && s.RecheckSocketOwner()
}

func (r *Router) searchProcessInfo(ctx context.Context, metadata *adapter.InboundContext, dnsQuery bool) {
	level := r.findProcessLevel(dnsQuery)
	if r.processSearcher == nil || level <= metadata.ProcessLookupLevel ||
		metadata.ProcessInfo != nil && metadata.ProcessLookupLevel == process.FindLevelNone ||
		!r.isLocalSource(metadata.Source.Addr) {
		return
	}
	var originDestination netip.AddrPort
	if metadata.OriginDestination.IsValid() {
		originDestination = metadata.OriginDestination.AddrPort()
	} else if metadata.Destination.IsIP() {
		originDestination = metadata.Destination.AddrPort()
	}
	var processInfo *adapter.ConnectionOwner
	var err error
	// UDP can reuse a tuple immediately. An open DNS carrier can also
	// change hands between queries without changing the transport tuple.
	if (dnsQuery || metadata.Network == N.NetworkUDP) && r.recheckSocketOwner() {
		if dnsQuery && metadata.Network == N.NetworkTCP && level == process.FindLevelPath {
			ctx = process.ContextWithFreshSocketPaths(ctx)
		}
		processInfo, err = process.FindProcessInfo(r.processSearcher, ctx, metadata.Network, metadata.Source.AddrPort(), originDestination, level)
	} else {
		processInfo, err = r.findProcessInfoCached(ctx, metadata.Network, metadata.Source.AddrPort(), originDestination, level)
	}
	metadata.ProcessLookupLevel = level
	if err != nil {
		r.logger.InfoContext(ctx, "failed to search process: ", err)
		return
	}
	metadata.ProcessInfo = processInfo
	if len(processInfo.ProcessPaths) > 0 {
		processPath := strings.Join(processInfo.ProcessPaths, ", ")
		if processInfo.UserName != "" {
			r.logger.DebugContext(ctx, "found process path: ", processPath, ", user: ", processInfo.UserName)
		} else if processInfo.UserId != -1 {
			r.logger.DebugContext(ctx, "found process path: ", processPath, ", user id: ", processInfo.UserId)
		} else {
			r.logger.DebugContext(ctx, "found process path: ", processPath)
		}
		return
	}
	if len(processInfo.PackageNames) > 0 {
		r.logger.DebugContext(ctx, "found package name: ", strings.Join(processInfo.PackageNames, ", "))
		return
	}
	if processInfo.UserId != -1 {
		if processInfo.UserName != "" {
			r.logger.DebugContext(ctx, "found user: ", processInfo.UserName)
		} else {
			r.logger.DebugContext(ctx, "found user id: ", processInfo.UserId)
		}
	}
}

func (r *Router) isLocalSource(source netip.Addr) bool {
	if source.IsLoopback() {
		return true
	}
	if r.platformInterface != nil {
		if slices.Contains(r.platformInterface.MyInterfaceAddress(), source) {
			return true
		}
	}
	for _, netInterface := range r.network.InterfaceFinder().Interfaces() {
		for _, prefix := range netInterface.Addresses {
			if prefix.Addr() == source {
				return true
			}
		}
	}
	return false
}
