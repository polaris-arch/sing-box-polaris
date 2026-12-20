package fakeip

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/experimental/cachefile"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
)

type fixedInitialCacheFixture struct {
	adapter.CacheFile
	storage                   *MemoryStorage
	metadata                  *adapter.FakeIPMetadata
	opened                    bool
	snapshots, resets, writes int
	failure                   error
}

func (f *fixedInitialCacheFixture) StoreFakeIP() bool { return true }
func (f *fixedInitialCacheFixture) FakeIPMetadata() *adapter.FakeIPMetadata {
	panic("lossy metadata read must not be used during initial preparation")
}

func (f *fixedInitialCacheFixture) FakeIPSaveMetadata(metadata *adapter.FakeIPMetadata) error {
	f.writes++
	copy := *metadata
	f.metadata = &copy
	return nil
}

func (f *fixedInitialCacheFixture) FakeIPStore(address netip.Addr, domain string) error {
	return f.storage.FakeIPStore(address, domain)
}

func (f *fixedInitialCacheFixture) FakeIPStoreAsync(address netip.Addr, domain string, l logger.Logger) {
	f.storage.FakeIPStoreAsync(address, domain, l)
}

func (f *fixedInitialCacheFixture) FakeIPLoad(address netip.Addr) (string, bool) {
	return f.storage.FakeIPLoad(address)
}

func (f *fixedInitialCacheFixture) FakeIPLoadDomain(domain string, ipv6 bool) (netip.Addr, bool) {
	return f.storage.FakeIPLoadDomain(domain, ipv6)
}

func (f *fixedInitialCacheFixture) FakeIPReset() error {
	f.resets++
	f.metadata = nil
	return f.storage.FakeIPReset()
}

func (f *fixedInitialCacheFixture) SnapshotFakeIP(context.Context) (adapter.FakeIPStorageSnapshot, error) {
	f.snapshots++
	if f.failure != nil {
		return adapter.FakeIPStorageSnapshot{}, f.failure
	}
	if !f.opened {
		return adapter.FakeIPStorageSnapshot{}, errors.New("fixture physical cache not open")
	}
	result := adapter.FakeIPStorageSnapshot{Mappings: make(map[netip.Addr]string)}
	if f.metadata != nil {
		copy := *f.metadata
		result.Metadata = &copy
	}
	f.storage.addressAccess.RLock()
	maps.Copy(result.Mappings, f.storage.addressCache)
	f.storage.addressAccess.RUnlock()
	return result, nil
}

func fixedInitialManager(t *testing.T, cache *fixedInitialCacheFixture) *Manager {
	t.Helper()
	ctx := service.ContextWithDefaultRegistry(context.Background())
	service.MustRegister[adapter.CacheFile](ctx, cache)
	manager := NewEmptyManager(ctx, log.NewNOPFactory().Logger())
	if err := manager.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := manager.Close(); err != nil {
			t.Error(err)
		}
	})
	return manager
}

func TestInitialPersistentPreparationWaitsForActualCache(t *testing.T) {
	cache := &fixedInitialCacheFixture{storage: NewMemoryStorage()}
	manager := fixedInitialManager(t, cache)
	prefix := netip.MustParsePrefix("198.18.0.0/29")
	candidate, err := manager.PrepareInitialPersistentRanges(context.Background(), prefix, netip.Prefix{}, cache)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { candidate.Abort(); candidate.ActivatePersistence() }()
	if cache.snapshots != 0 || candidate.namespace.store.storage != nil {
		t.Fatal("constructor touched cache or substituted memory")
	}
	if _, _, err = candidate.PrepareCommit(); !errors.Is(err, ErrInitialPersistentBindingRequired) {
		t.Fatal("unbound persistent candidate committed", err)
	}
	if err = candidate.InitializePersistentStorage(context.Background()); err == nil {
		t.Fatal("unopened cache accepted")
	}
	cache.opened = true
	if err = candidate.InitializePersistentStorage(context.Background()); err != nil {
		t.Fatal(err)
	}
	if cache.resets != 0 || cache.writes != 0 {
		t.Fatal("initialization mutated persistent data")
	}
	commit, _, err := candidate.PrepareCommit()
	if err != nil {
		t.Fatal(err)
	}
	commit.Publish()
	candidate.ActivatePersistence()
	store, err := manager.Borrow(prefix, netip.Prefix{})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	address, err := store.Create("first.example", false)
	if err != nil || address != netip.MustParseAddr("198.18.0.2") {
		t.Fatal("baseline first cursor changed", address, err)
	}
	if cache.resets != 0 || cache.writes != 1 {
		t.Fatal("baseline cursor reservation changed", cache.resets, cache.writes)
	}
}

func TestInitialPersistentResumeAndDailyReusePreserveAllocator(t *testing.T) {
	prefix := netip.MustParsePrefix("198.18.0.0/29")
	cache := &fixedInitialCacheFixture{storage: NewMemoryStorage(), opened: true, metadata: &adapter.FakeIPMetadata{Inet4Range: prefix, Inet4Current: netip.MustParseAddr("198.18.0.5")}}
	saved := netip.MustParseAddr("198.18.0.2")
	_ = cache.storage.FakeIPStore(saved, "saved.example")
	manager := fixedInitialManager(t, cache)
	candidate, err := manager.PrepareInitialPersistentRanges(context.Background(), prefix, netip.Prefix{}, cache)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { candidate.Abort(); candidate.ActivatePersistence() }()
	if err = candidate.InitializePersistentStorage(context.Background()); err != nil {
		t.Fatal(err)
	}
	commit, _, err := candidate.PrepareCommit()
	if err != nil {
		t.Fatal(err)
	}
	commit.Publish()
	candidate.ActivatePersistence()
	original := manager.store
	daily, err := manager.PrepareRanges(context.Background(), prefix, netip.Prefix{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { daily.Abort(); daily.ActivatePersistence() }()
	if daily.namespace.store != original || daily.namespace != manager.active {
		t.Fatal("same-range edit recreated allocator")
	}
	if cache.resets != 0 || cache.writes != 0 || manager.store.inet4Current != netip.MustParseAddr("198.18.0.5") {
		t.Fatal("daily preparation changed cursor")
	}
	store, err := manager.Borrow(prefix, netip.Prefix{})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	address, err := store.Create("saved.example", false)
	if err != nil || address != saved {
		t.Fatal("persisted mapping changed", address, err)
	}
	address, err = store.Create("next.example", false)
	if err != nil || address != netip.MustParseAddr("198.18.0.6") {
		t.Fatal("persisted cursor did not resume", address, err)
	}
}

func TestInitialPersistentInvalidMetadataNeverResets(t *testing.T) {
	prefix := netip.MustParsePrefix("198.18.0.0/29")
	for _, metadata := range []*adapter.FakeIPMetadata{
		{Inet4Range: netip.MustParsePrefix("198.19.0.0/29"), Inet4Current: netip.MustParseAddr("198.19.0.1")},
		{Inet4Range: prefix, Inet4Current: netip.MustParseAddr("198.18.0.7")},
	} {
		cache := &fixedInitialCacheFixture{storage: NewMemoryStorage(), opened: true, metadata: metadata}
		_ = cache.storage.FakeIPStore(netip.MustParseAddr("198.19.0.2"), "old.example")
		manager := fixedInitialManager(t, cache)
		candidate, err := manager.PrepareInitialPersistentRanges(context.Background(), prefix, netip.Prefix{}, cache)
		if err != nil {
			t.Fatal(err)
		}
		err = candidate.InitializePersistentStorage(context.Background())
		if metadata.Inet4Range != prefix {
			// A changed range follows upstream: reset once, cursor from the start.
			if err != nil || cache.resets != 1 || cache.writes != 0 || candidate.namespace.store.inet4Current != prefix.Addr().Next() {
				t.Fatal("changed range did not restart on a reset cache", err, cache.resets)
			}
			if _, found := cache.storage.FakeIPLoad(netip.MustParseAddr("198.19.0.2")); found {
				t.Fatal("old-range mapping survived reset")
			}
			candidate.Abort()
			candidate.ActivatePersistence()
			continue
		}
		if !errors.Is(err, ErrInitialPersistentMetadata) {
			t.Fatal("invalid metadata accepted", err)
		}
		candidate.Abort()
		candidate.ActivatePersistence()
		if cache.resets != 0 || cache.writes != 0 || candidate.namespace.store.storage != nil {
			t.Fatal("failed initialization changed storage")
		}
	}
}

func TestOrdinaryPrepareNeverReadsUnopenedPersistentCache(t *testing.T) {
	cache := &fixedInitialCacheFixture{storage: NewMemoryStorage()}
	manager := fixedInitialManager(t, cache)
	if _, err := manager.PrepareRanges(context.Background(), netip.MustParsePrefix("198.18.0.0/29"), netip.Prefix{}); !errors.Is(err, ErrInitialPersistentBindingRequired) {
		t.Fatal(err)
	}
	if cache.snapshots != 0 || cache.resets != 0 || cache.writes != 0 {
		t.Fatal("ordinary prepare touched unopened persistent cache")
	}
}

var (
	familyInet4 = netip.MustParsePrefix("198.18.0.0/15")
	familyInet6 = netip.MustParsePrefix("2001:2::/48")
)

type familyCache struct {
	*cachefile.CacheFile
	scope *adapter.Scope
}

func openFamilyCache(t *testing.T, path string) *familyCache {
	t.Helper()
	cache := cachefile.New(context.Background(), logger.NOP(), option.CacheFileOptions{Path: path, StoreFakeIP: true})
	scope := adapter.NewScope(context.Background(), log.NewNOPFactory().Logger())
	if err := cache.Start(adapter.StartStateInitialize, scope); err != nil {
		t.Fatal(err)
	}
	return &familyCache{CacheFile: cache, scope: scope}
}

// crash drops queued writes and releases the file without any Close flush.
func (c *familyCache) crash(t *testing.T) {
	t.Helper()
	if err := c.DB.Close(); err != nil {
		t.Fatal(err)
	}
}

// coldStart binds the persistent allocator exactly as the initial graph does.
func coldStart(t *testing.T, cache *familyCache, inet4Range, inet6Range netip.Prefix) (*Manager, error) {
	t.Helper()
	return coldStartWith(t, cache.CacheFile, inet4Range, inet6Range)
}

func coldStartWith(t *testing.T, cache adapter.CacheFile, inet4Range, inet6Range netip.Prefix) (*Manager, error) {
	t.Helper()
	ctx := service.ContextWithDefaultRegistry(context.Background())
	service.MustRegister[adapter.CacheFile](ctx, cache)
	manager := NewEmptyManager(ctx, log.NewNOPFactory().Logger())
	if err := manager.Start(); err != nil {
		t.Fatal(err)
	}
	candidate, err := manager.PrepareInitialPersistentRanges(context.Background(), inet4Range, inet6Range, cache)
	if err != nil {
		t.Fatal(err)
	}
	if err = candidate.InitializePersistentStorage(context.Background()); err != nil {
		candidate.Abort()
		return nil, err
	}
	commit, _, err := candidate.PrepareCommit()
	if err != nil {
		t.Fatal(err)
	}
	commit.Publish()
	candidate.ActivatePersistence()
	return manager, nil
}

func familyCreate(t *testing.T, manager *Manager, domain string, ipv6 bool) netip.Addr {
	t.Helper()
	inet4, inet6, _ := manager.RuntimeRangeIdentity()
	store, err := manager.Borrow(inet4, inet6)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	address, err := store.Create(domain, ipv6)
	if err != nil {
		t.Fatal(err)
	}
	return address
}

func familyLookup(manager *Manager, address netip.Addr) string {
	domain, _ := manager.RecognitionStore().Lookup(address)
	return domain
}

func familyToggleCommit(t *testing.T, manager *Manager, cache *familyCache, inet6Range netip.Prefix) (*RangeMigration, *RangeCommit) {
	t.Helper()
	candidate, err := manager.PreparePersistentFamilyToggle(context.Background(), familyInet4, inet6Range, cache.CacheFile)
	if err != nil {
		t.Fatal(err)
	}
	commit, _, err := candidate.PrepareCommit()
	if err != nil {
		t.Fatal(err)
	}
	return candidate, commit
}

func familySnapshot(t *testing.T, cache *familyCache) adapter.FakeIPStorageSnapshot {
	t.Helper()
	snapshot, err := cache.SnapshotFakeIP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestPersistentFamilyToggleAddKeepsIPv4AndSurvivesColdStart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	cache := openFamilyCache(t, path)
	manager, err := coldStart(t, cache, familyInet4, netip.Prefix{})
	if err != nil {
		t.Fatal(err)
	}
	v4 := familyCreate(t, manager, "v4.example", false)
	candidate, commit := familyToggleCommit(t, manager, cache, familyInet6)
	commit.Publish()
	candidate.ActivatePersistence()
	if familyLookup(manager, v4) != "v4.example" || familyCreate(t, manager, "v4.example", false) != v4 {
		t.Fatal("IPv4 mapping changed by IPv6 addition")
	}
	if next := familyCreate(t, manager, "next.example", false); next == v4 {
		t.Fatal("IPv4 cursor restarted")
	}
	v6 := familyCreate(t, manager, "v6.example", true)
	if !familyInet6.Contains(v6) || familyLookup(manager, v6) != "v6.example" {
		t.Fatal("added IPv6 range does not allocate", v6)
	}
	if err = manager.Close(); err != nil {
		t.Fatal(err)
	}
	if err = cache.scope.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openFamilyCache(t, path)
	defer reopened.scope.Close()
	cold, err := coldStart(t, reopened, familyInet4, familyInet6)
	if err != nil {
		t.Fatal("cold start rejected the committed image", err)
	}
	defer cold.Close()
	if familyLookup(cold, v4) != "v4.example" || familyLookup(cold, v6) != "v6.example" {
		t.Fatal("cold start lost mappings")
	}
}

func TestPersistentFamilyToggleRemovePurgesIPv6WithoutCrossMapping(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	cache := openFamilyCache(t, path)
	manager, err := coldStart(t, cache, familyInet4, familyInet6)
	if err != nil {
		t.Fatal(err)
	}
	v4 := familyCreate(t, manager, "v4.example", false)
	flushed := familyCreate(t, manager, "old.example", true)
	if err = cache.FlushFakeIP(context.Background()); err != nil {
		t.Fatal(err)
	}
	queued := familyCreate(t, manager, "queued.example", true)
	candidate, commit := familyToggleCommit(t, manager, cache, netip.Prefix{})
	commit.Publish()
	candidate.ActivatePersistence()
	snapshot := familySnapshot(t, cache)
	for address := range snapshot.Mappings {
		if address.Is6() {
			t.Fatal("IPv6 mapping survived removal", address)
		}
	}
	if snapshot.Metadata == nil || snapshot.Metadata.Inet6Range.IsValid() || snapshot.Metadata.Inet4Range != familyInet4 || snapshot.Mappings[v4] != "v4.example" {
		t.Fatal("removal metadata or IPv4 mapping wrong", snapshot.Metadata)
	}
	if _, found := cache.FakeIPLoadDomain("old.example", true); found {
		t.Fatal("IPv6 reverse mapping survived removal")
	}
	if familyLookup(manager, flushed) != "" || familyLookup(manager, queued) != "" {
		t.Fatal("unleased IPv6 address still recognized")
	}
	// Re-adding IPv6 resumes after the removed cursor; an old address is never reissued.
	candidate, commit = familyToggleCommit(t, manager, cache, familyInet6)
	commit.Publish()
	candidate.ActivatePersistence()
	again := familyCreate(t, manager, "old.example", true)
	if again == flushed || again == queued || familyLookup(manager, flushed) != "" || familyLookup(manager, again) != "old.example" {
		t.Fatal("re-added IPv6 reused a removed identity", again, flushed, queued)
	}
	if err = manager.Close(); err != nil {
		t.Fatal(err)
	}
	if err = cache.scope.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openFamilyCache(t, path)
	defer reopened.scope.Close()
	cold, err := coldStart(t, reopened, familyInet4, familyInet6)
	if err != nil {
		t.Fatal(err)
	}
	defer cold.Close()
	if familyLookup(cold, v4) != "v4.example" || familyLookup(cold, again) != "old.example" || familyLookup(cold, flushed) != "" {
		t.Fatal("reopened cache crossed IPv6 identities")
	}
}

func TestPersistentFamilyToggleRetainsLeasedIPv6Answer(t *testing.T) {
	cache := openFamilyCache(t, filepath.Join(t.TempDir(), "cache.db"))
	defer cache.scope.Close()
	manager, err := coldStart(t, cache, familyInet4, familyInet6)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	v6 := familyCreate(t, manager, "leased.example", true)
	answer, err := manager.ProtectAnswer(&mDNS.Msg{Answer: []mDNS.RR{&mDNS.AAAA{
		Hdr:  mDNS.RR_Header{Name: "leased.example.", Rrtype: mDNS.TypeAAAA, Class: mDNS.ClassINET, Ttl: 3600},
		AAAA: net.IP(v6.AsSlice()),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	answer.Delivered(time.Now())
	candidate, commit := familyToggleCommit(t, manager, cache, netip.Prefix{})
	commit.Publish()
	candidate.ActivatePersistence()
	if !manager.RecognitionStore().Contains(v6) || familyLookup(manager, v6) != "leased.example" {
		t.Fatal("leased IPv6 answer lost recognition after removal")
	}
}

func TestPersistentFamilyToggleCommitFailureKeepsOldState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	cache := openFamilyCache(t, path)
	manager, err := coldStart(t, cache, familyInet4, familyInet6)
	if err != nil {
		t.Fatal(err)
	}
	v4 := familyCreate(t, manager, "v4.example", false)
	v6 := familyCreate(t, manager, "v6.example", true)
	if err = cache.FlushFakeIP(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := familySnapshot(t, cache)
	// An empty domain fails inside the transaction, after the IPv6 purge.
	poison := netip.MustParseAddr("198.18.0.200")
	cache.FakeIPStoreAsync(poison, "", nil)
	failed, err := manager.PreparePersistentFamilyToggle(context.Background(), familyInet4, netip.Prefix{}, cache.CacheFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = failed.PrepareCommit(); err == nil {
		t.Fatal("failed transaction committed")
	}
	failed.Abort()
	cache.FakeIPStoreAsync(poison, "repaired.example", nil)
	after := familySnapshot(t, cache)
	delete(after.Mappings, poison)
	if !reflect.DeepEqual(before.Metadata, after.Metadata) || !maps.Equal(before.Mappings, after.Mappings) {
		t.Fatal("failed commit changed the durable image")
	}
	if inet4, inet6, _ := manager.RuntimeRangeIdentity(); inet4 != familyInet4 || inet6 != familyInet6 || familyLookup(manager, v6) != "v6.example" || familyCreate(t, manager, "next6.example", true) == v6 {
		t.Fatal("failed commit changed the active allocator")
	}
	// A committed toggle whose publication aborts restores the exact image.
	if err = cache.FlushFakeIP(context.Background()); err != nil {
		t.Fatal(err)
	}
	before = familySnapshot(t, cache)
	queued := familyCreate(t, manager, "queued.example", true)
	candidate, commit := familyToggleCommit(t, manager, cache, netip.Prefix{})
	commit.Abort()
	candidate.ActivatePersistence()
	after = familySnapshot(t, cache)
	delete(after.Mappings, queued)
	if after.Metadata == nil || after.Metadata.Inet6Range != familyInet6 || !maps.Equal(before.Mappings, after.Mappings) {
		t.Fatal("aborted publication did not restore the image", after.Metadata)
	}
	if familyLookup(manager, v4) != "v4.example" || familyLookup(manager, v6) != "v6.example" || familyLookup(manager, queued) != "queued.example" {
		t.Fatal("aborted publication lost base mappings")
	}
	if err = manager.Close(); err != nil {
		t.Fatal(err)
	}
	if err = cache.scope.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openFamilyCache(t, path)
	defer reopened.scope.Close()
	cold, err := coldStart(t, reopened, familyInet4, familyInet6)
	if err != nil {
		t.Fatal(err)
	}
	defer cold.Close()
	if familyLookup(cold, v6) != "v6.example" || familyLookup(cold, queued) != "queued.example" {
		t.Fatal("restored image lost IPv6 mappings")
	}
}

func TestPersistentFamilyToggleCrashAfterCommitColdStarts(t *testing.T) {
	for _, removeIPv6 := range []bool{true, false} {
		path := filepath.Join(t.TempDir(), "cache.db")
		before6, after6 := familyInet6, netip.Prefix{}
		if !removeIPv6 {
			before6, after6 = after6, before6
		}
		cache := openFamilyCache(t, path)
		manager, err := coldStart(t, cache, familyInet4, before6)
		if err != nil {
			t.Fatal(err)
		}
		v4 := familyCreate(t, manager, "v4.example", false)
		if removeIPv6 {
			familyCreate(t, manager, "v6.example", true)
		}
		// Process death after the transaction, before publication.
		familyToggleCommit(t, manager, cache, after6)
		cache.crash(t)
		reopened := openFamilyCache(t, path)
		cold, err := coldStart(t, reopened, familyInet4, after6)
		if err != nil {
			t.Fatal("cold start rejected the committed image", removeIPv6, err)
		}
		if familyLookup(cold, v4) != "v4.example" {
			t.Fatal("cold start lost IPv4 mapping", removeIPv6)
		}
		next := familyCreate(t, cold, "next.example", false)
		if next == v4 {
			t.Fatal("cold start reissued an IPv4 address", removeIPv6)
		}
		_ = cold.Close()
		_ = reopened.scope.Close()
	}
}

// undoFailureCache commits the real transaction but cannot restore it.
type undoFailureCache struct{ *cachefile.CacheFile }

func (c *undoFailureCache) FakeIPCommitFamilyChange(metadata *adapter.FakeIPMetadata, purgeIPv6 bool) (func() error, error) {
	if _, err := c.CacheFile.FakeIPCommitFamilyChange(metadata, purgeIPv6); err != nil {
		return nil, err
	}
	return func() error { return errors.New("injected undo failure") }, nil
}

// A failed undo is reported, and the durable image still cold-starts with
// either the published-old or the unpublished-new configuration.
func TestPersistentFamilyToggleFailedUndoReportsAndColdStarts(t *testing.T) {
	for _, removeIPv6 := range []bool{true, false} {
		for _, allocate := range []bool{false, true} {
			before6, after6 := familyInet6, netip.Prefix{}
			if !removeIPv6 {
				before6, after6 = after6, before6
			}
			path := filepath.Join(t.TempDir(), "cache.db")
			cache := openFamilyCache(t, path)
			failing := &undoFailureCache{cache.CacheFile}
			manager, err := coldStartWith(t, failing, familyInet4, before6)
			if err != nil {
				t.Fatal(err)
			}
			v4 := familyCreate(t, manager, "v4.example", false)
			if removeIPv6 {
				familyCreate(t, manager, "v6.example", true)
			}
			candidate, err := manager.PreparePersistentFamilyToggle(context.Background(), familyInet4, after6, failing)
			if err != nil {
				t.Fatal(err)
			}
			commit, _, err := candidate.PrepareCommit()
			if err != nil {
				t.Fatal(err)
			}
			if err = commit.Abort(); !errors.Is(err, ErrFamilyRestoreIncomplete) {
				t.Fatal("failed undo was not reported", err)
			}
			candidate.ActivatePersistence()
			if metadata := familySnapshot(t, cache).Metadata; metadata == nil || metadata.Inet6Range != after6 {
				t.Fatal("injected undo failure did not leave the committed image", metadata)
			}
			if inet4, inet6, _ := manager.RuntimeRangeIdentity(); inet4 != familyInet4 || inet6 != before6 {
				t.Fatal("aborted toggle replaced the active allocator", inet6)
			}
			// The base allocator rewrites its ranges before its next mapping,
			// including an IPv6 mapping the committed image no longer covers.
			var next netip.Addr
			if allocate {
				next = familyCreate(t, manager, "next.example", removeIPv6)
				if err = cache.FlushFakeIP(context.Background()); err != nil {
					t.Fatal(err)
				}
				if metadata := familySnapshot(t, cache).Metadata; metadata == nil || metadata.Inet6Range != before6 {
					t.Fatal("base allocator wrote a mapping without its ranges", metadata)
				}
			}
			cache.crash(t)
			image, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			for _, inet6 := range []netip.Prefix{before6, after6} {
				copyPath := filepath.Join(t.TempDir(), "cache.db")
				if err = os.WriteFile(copyPath, image, 0o600); err != nil {
					t.Fatal(err)
				}
				reopened := openFamilyCache(t, copyPath)
				cold, err := coldStart(t, reopened, familyInet4, inet6)
				if err != nil {
					t.Fatal("cold start failed after a failed undo", removeIPv6, allocate, inet6, err)
				}
				if allocate && inet6 == before6 && familyLookup(cold, next) != "next.example" {
					t.Fatal("cold start lost the mapping written after the failed undo", removeIPv6)
				}
				if !allocate && inet6 == after6 && familyLookup(cold, v4) != "v4.example" {
					t.Fatal("cold start lost the IPv4 mapping of the committed image", removeIPv6)
				}
				_ = cold.Close()
				_ = reopened.scope.Close()
			}
		}
	}
}

// Plan reads the same predicate Prepare enforces, so a verdict never diverges.
func TestPersistentFamilyToggleReadinessMatchesPrepare(t *testing.T) {
	cache := openFamilyCache(t, filepath.Join(t.TempDir(), "cache.db"))
	defer cache.scope.Close()
	other := openFamilyCache(t, filepath.Join(t.TempDir(), "other.db"))
	defer other.scope.Close()
	manager, err := coldStart(t, cache, familyInet4, netip.Prefix{})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	for _, item := range []struct {
		name  string
		cache adapter.CacheFile
		inet4 netip.Prefix
		inet6 netip.Prefix
		ready bool
	}{
		{"add IPv6", cache.CacheFile, familyInet4, familyInet6, true},
		{"no family change", cache.CacheFile, familyInet4, netip.Prefix{}, false},
		{"IPv4 changed", cache.CacheFile, netip.MustParsePrefix("198.20.0.0/15"), familyInet6, false},
		{"foreign cache instance", other.CacheFile, familyInet4, familyInet6, false},
		{"no cache", nil, familyInet4, familyInet6, false},
	} {
		if manager.CanTogglePersistentFamily(item.cache, item.inet4, item.inet6) != item.ready {
			t.Fatal(item.name, "readiness diverged")
		}
		candidate, err := manager.PreparePersistentFamilyToggle(context.Background(), item.inet4, item.inet6, item.cache)
		if item.ready != (err == nil) {
			t.Fatal(item.name, "Prepare diverged from readiness", err)
		}
		if candidate != nil {
			candidate.Abort()
		}
	}
}

// The retired-lease lookup covers every persistent miss, but only a published
// toggle can retire a leased namespace: the bootstrap namespace leases nothing
// and the initial persistent namespace's own leases never bypass the cache.
func TestPersistentRetiredLeaseLookupNeedsAPublishedToggle(t *testing.T) {
	cache := openFamilyCache(t, filepath.Join(t.TempDir(), "cache.db"))
	defer cache.scope.Close()
	ctx := service.ContextWithDefaultRegistry(context.Background())
	service.MustRegister[adapter.CacheFile](ctx, cache.CacheFile)
	manager := NewEmptyManager(ctx, log.NewNOPFactory().Logger())
	if err := manager.Start(); err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	answer := func(address netip.Addr, domain string) (adapter.FakeIPAnswerLease, error) {
		return manager.ProtectAnswer(&mDNS.Msg{Answer: []mDNS.RR{&mDNS.AAAA{
			Hdr:  mDNS.RR_Header{Name: domain + ".", Rrtype: mDNS.TypeAAAA, Class: mDNS.ClassINET, Ttl: 3600},
			AAAA: net.IP(address.AsSlice()),
		}}})
	}
	if lease, err := answer(familyInet6.Addr().Next(), "early.example"); lease != nil || err != nil {
		t.Fatal("bootstrap namespace leased an answer", lease, err)
	}
	candidate, err := manager.PrepareInitialPersistentRanges(context.Background(), familyInet4, familyInet6, cache.CacheFile)
	if err != nil {
		t.Fatal(err)
	}
	if err = candidate.InitializePersistentStorage(context.Background()); err != nil {
		t.Fatal(err)
	}
	commit, _, err := candidate.PrepareCommit()
	if err != nil {
		t.Fatal(err)
	}
	commit.Publish()
	candidate.ActivatePersistence()
	if familyLookup(manager, familyInet6.Addr().Next()) != "" {
		t.Fatal("bootstrap answer recognized after initial binding")
	}
	v6 := familyCreate(t, manager, "leased.example", true)
	lease, err := answer(v6, "leased.example")
	if err != nil || lease == nil {
		t.Fatal(lease, err)
	}
	lease.Delivered(time.Now())
	if err = cache.FakeIPReset(); err != nil {
		t.Fatal(err)
	}
	if familyLookup(manager, v6) != "" {
		t.Fatal("active namespace lease bypassed the cache without a toggle")
	}
}
