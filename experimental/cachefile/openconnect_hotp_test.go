package cachefile

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
)

func TestOpenConnectHOTPCounterSurvivesCacheReopen(t *testing.T) {
	options := option.CacheFileOptions{Path: filepath.Join(t.TempDir(), "cache.db"), CacheID: "polaris"}
	key := [32]byte{1}
	run := func(minimum, expected uint64) {
		t.Helper()
		cache := New(context.Background(), logger.NOP(), options)
		if err := cache.start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cache.flushTimer.Stop() })
		counter, err := cache.ReserveOpenConnectHOTP(key, minimum)
		if closeErr := cache.closeRuntimeDatabase(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if counter != expected || err != nil {
			t.Fatalf("reserve with minimum %d = %d, %v; want %d", minimum, counter, err, expected)
		}
	}
	run(0, 0)
	run(0, 1)
	run(10, 10)
	run(0, 11)
}
