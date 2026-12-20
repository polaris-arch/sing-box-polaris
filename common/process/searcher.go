package process

import (
	"context"
	"net/netip"
	"os/user"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-tun"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
)

type FindLevel = adapter.ProcessLookupLevel

const (
	FindLevelNone  = adapter.ProcessLookupNone
	FindLevelOwner = adapter.ProcessLookupOwner
	FindLevelPath  = adapter.ProcessLookupPath
)

type Searcher interface {
	FindProcessInfo(ctx context.Context, network string, source netip.AddrPort, destination netip.AddrPort, level FindLevel) (*adapter.ConnectionOwner, error)
	ResetCache()
	Close() error
}

var ErrNotFound = E.New("process not found")

type Config struct {
	Logger         log.ContextLogger
	PackageManager tun.PackageManager
}

type lookupDisabledKey struct{}

// ContextWithLookupDisabled binds the launcher's process lookup policy to one instance.
func ContextWithLookupDisabled(ctx context.Context) context.Context {
	return context.WithValue(ctx, lookupDisabledKey{}, struct{}{})
}

func LookupDisabled(ctx context.Context) bool {
	_, disabled := ctx.Value(lookupDisabledKey{}).(struct{})
	return disabled
}

type freshSocketPathsKey struct{}

// ContextWithFreshSocketPaths requests the current owner for a new query on
// an existing transport tuple, not the owner that first opened it.
func ContextWithFreshSocketPaths(ctx context.Context) context.Context {
	return context.WithValue(ctx, freshSocketPathsKey{}, struct{}{})
}

func FindProcessInfo(searcher Searcher, ctx context.Context, network string, source netip.AddrPort, destination netip.AddrPort, level FindLevel) (*adapter.ConnectionOwner, error) {
	info, err := searcher.FindProcessInfo(ctx, network, source, destination, level)
	if err != nil {
		return nil, err
	}
	if info.UserId != -1 && info.UserName == "" {
		osUser, _ := user.LookupId(F.ToString(info.UserId))
		if osUser != nil {
			info.UserName = osUser.Username
		}
	}
	return info, nil
}

// dosPathFromDevicePath maps a Windows NT image path such as
// \Device\HarddiskVolume3\Windows\System32\svchost.exe to its drive form.
// It has no build tag so the mapping is tested on every host.
func dosPathFromDevicePath(path string, devices map[string]string) (string, bool) {
	rest, isDevice := strings.CutPrefix(path, `\Device\`)
	name, _, _ := strings.Cut(rest, `\`)
	drive, loaded := devices[`\Device\`+name]
	if !isDevice || !loaded {
		return "", false
	}
	return drive + rest[len(name):], true
}
