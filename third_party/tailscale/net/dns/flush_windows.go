// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package dns

import (
	"fmt"
	"log"
	"os/exec"
	"syscall"
	"time"

	"github.com/sagernet/tailscale/util/coalescedop"
	"golang.org/x/sys/windows"
)

var (
	flushDNSOp    = coalescedop.New(doFlushDNS)
	registerDNSOp = coalescedop.New(doRegisterDNS)
)

func doFlushDNS() {
	if err := flushCaches(); err != nil {
		log.Printf("error flushing Windows resolver cache: %v", err)
	}
}

type resolverCacheFlushProcedure interface {
	Find() error
	Call(...uintptr) (uintptr, uintptr, error)
}

// Keep the native procedure private and replaceable by tests without loading a DLL.
var resolverCacheDLL = windows.NewLazySystemDLL("dnsapi.dll")
var resolverCacheFlush resolverCacheFlushProcedure = resolverCacheDLL.NewProc("DnsFlushResolverCache")

func flushCaches() error {
	// Call panics if the procedure is missing unless Find succeeds first.
	if err := resolverCacheFlush.Find(); err != nil {
		return fmt.Errorf("find DnsFlushResolverCache: %w", err)
	}
	result, _, lastErr := resolverCacheFlush.Call()
	// The result is a 32-bit BOOL. LastError can be stale after success.
	if int32(result) != 0 {
		return nil
	}
	if lastErr == nil || lastErr == windows.ERROR_SUCCESS {
		return fmt.Errorf("DnsFlushResolverCache: returned FALSE without a last error")
	}
	return fmt.Errorf("DnsFlushResolverCache: %w", lastErr)
}

func doRegisterDNS() {
	t0 := time.Now()
	cmd := exec.Command("ipconfig", "/registerdns")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.DETACHED_PROCESS,
	}
	err := cmd.Run()
	d := time.Since(t0).Round(time.Millisecond)
	if err != nil {
		log.Printf("error running ipconfig /registerdns after %v: %v", d, err)
	} else {
		log.Printf("ran ipconfig /registerdns in %v", d)
	}
}

// Flush clears the local resolver cache.
//
// Only Windows has a public dns.Flush, needed in tailscaled_windows.go.
// Other platforms like Linux need a different flush implementation
// depending on the DNS manager. There is a FlushCaches method on the manager
// which can be used on all platforms.
//
// Flush is non-blocking; it coalesces concurrent and rapid successive
// calls so that at most one cache flush is in flight at a time,
// with at most one additional execution queued.
func Flush() {
	flushDNSOp.Do()
}

// registerDNS forces DNS re-registration in Active Directory. This
// invokes an undocumented hidden function that forces Windows to
// notice that adapter settings have changed, which makes the DNS
// settings actually take effect.
//
// registerDNS is non-blocking; it coalesces concurrent and rapid
// successive calls so that at most one ipconfig /registerdns is in
// flight at a time, with at most one additional execution queued.
func registerDNS() {
	registerDNSOp.Do()
}
