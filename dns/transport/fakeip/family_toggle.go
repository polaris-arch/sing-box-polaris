package fakeip

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/dns/transport/lifecycle"
	"github.com/sagernet/sing/service"
)

// PersistentFamilyStorage is the store_fakeip cache contract for adding or
// removing only the IPv6 range. The commit is one transaction; the returned
// undo restores the exact previous image if publication aborts afterwards.
type PersistentFamilyStorage interface {
	adapter.FakeIPStorage
	FakeIPCommitFamilyChange(metadata *adapter.FakeIPMetadata, purgeIPv6 bool) (func() error, error)
}

type familyToggle struct {
	storage PersistentFamilyStorage
	undo    func() error
}

// PreparePersistentFamilyToggle keeps the persistent IPv4 range, cursor and
// mappings in place and only adds or removes the IPv6 range. The new namespace
// shares the same cache. Cursors are copied and the cache is changed only at
// PrepareCommit, under both the allocation and the mapping fence.
func (m *Manager) PreparePersistentFamilyToggle(ctx context.Context, inet4Range, inet6Range netip.Prefix, cache adapter.CacheFile) (*RangeMigration, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validRanges(inet4Range, inet6Range); err != nil {
		return nil, err
	}
	storage, ok := m.familyToggleStorage(cache)
	if !ok {
		return nil, ErrPersistentMigrationRequired
	}
	done, ok := m.work.Reserve()
	if !ok {
		return nil, lifecycle.ErrStopped
	}
	if !m.started.Load() {
		done()
		return nil, ErrManagerNotStarted
	}
	inet4Range, inet6Range = inet4Range.Masked(), inet6Range.Masked()
	m.mappingAccess.Lock()
	defer m.mappingAccess.Unlock()
	m.protection.prune(m.now())
	m.collectNamespacesLocked()
	base := m.active
	if !m.familyToggleBaseLocked(storage, inet4Range, inet6Range) {
		done()
		return nil, ErrPersistentMigrationRequired
	}
	if m.nextNamespace == ^uint64(0) {
		done()
		return nil, ErrMigrationStale
	}
	m.nextNamespace++
	store := NewStore(m.store.ctx, m.store.logger, inet4Range, inet6Range)
	store.storage = base.store.storage
	namespace := &memoryNamespace{id: m.nextNamespace, store: store, owned: make(map[netip.Addr]struct{})}
	m.namespaces[namespace.id] = namespace
	return &RangeMigration{manager: m, namespace: namespace, base: base, permit: NewAnswerPermit(), done: done, toggle: &familyToggle{storage: storage}}, nil
}

// CanTogglePersistentFamily reports whether PreparePersistentFamilyToggle
// would accept these ranges against the current allocator. Plan uses it so a
// hot-apply verdict matches what Apply accepts; Prepare rechecks in its fence.
func (m *Manager) CanTogglePersistentFamily(cache adapter.CacheFile, inet4Range, inet6Range netip.Prefix) bool {
	storage, ok := m.familyToggleStorage(cache)
	if !ok || validRanges(inet4Range, inet6Range) != nil || !m.started.Load() {
		return false
	}
	m.mappingAccess.Lock()
	defer m.mappingAccess.Unlock()
	return m.familyToggleBaseLocked(storage, inet4Range.Masked(), inet6Range.Masked())
}

func (m *Manager) familyToggleStorage(cache adapter.CacheFile) (PersistentFamilyStorage, bool) {
	storage, ok := cache.(PersistentFamilyStorage)
	return storage, ok && cache.StoreFakeIP() && service.FromContext[adapter.CacheFile](m.store.ctx) == cache
}

// The ranges must be masked. Only the IPv6 range may appear or disappear.
func (m *Manager) familyToggleBaseLocked(storage PersistentFamilyStorage, inet4Range, inet6Range netip.Prefix) bool {
	base := m.active
	return base != nil && !base.empty && m.authority == nil && base.store.storage == adapter.FakeIPStorage(storage) &&
		base.store.inet4Range == inet4Range && base.store.inet6Range.IsValid() != inet6Range.IsValid()
}

// A toggle also holds allocationAccess: an allocator reserves metadata outside
// mappingAccess and must not write the old ranges over the committed ones.
func (c *RangeMigration) lockFence() {
	if c.toggle != nil {
		c.manager.allocationAccess.Lock()
	}
	c.manager.mappingAccess.Lock()
}

func (c *RangeMigration) unlockFence() {
	c.manager.mappingAccess.Unlock()
	if c.toggle != nil {
		c.manager.allocationAccess.Unlock()
	}
}

// The IPv4 cursor continues the base allocator. A re-added IPv6 range resumes
// after the last removed cursor so leased old answers are never reissued.
func (c *RangeMigration) commitFamilyToggleLocked() error {
	base, store := c.base.store, c.namespace.store
	base.addressAccess.Lock()
	store.inet4Current = base.inet4Current
	base.addressAccess.Unlock()
	if store.inet6Range.IsValid() {
		store.inet6Current = store.inet6Range.Addr().Next()
		if resume := c.manager.inet6Resume; usable(store.inet6Range, resume) {
			store.inet6Current = resume
		}
	}
	undo, err := c.toggle.storage.FakeIPCommitFamilyChange(store.reservationMetadata(), !store.inet6Range.IsValid())
	if err != nil {
		return err
	}
	store.reservedCount = reservedAddressCount
	c.toggle.undo = undo
	return nil
}

// The retired allocator shares the cache, so it must never write again.
func (c *RangeMigration) publishFamilyToggleLocked() {
	if c.toggle == nil {
		return
	}
	base := c.base.store
	base.addressAccess.Lock()
	if !c.namespace.store.inet6Range.IsValid() {
		c.manager.inet6Resume = base.inet6Current
	}
	base.storage = nil
	base.addressAccess.Unlock()
}

// Restore the base image after a committed toggle loses publication. The base
// allocator rewrites its own metadata before its next mapping either way, so a
// failed undo cannot leave a mapping outside the persisted ranges. The failure
// is still returned so the runtime receipt reports degraded compensation.
func (c *RangeMigration) abortFamilyToggleLocked() error {
	if c.toggle == nil || c.toggle.undo == nil {
		return nil
	}
	undo := c.toggle.undo
	c.toggle.undo = nil
	err := undo()
	if err != nil {
		c.base.store.logger.Error("restore fake-IP family change after aborted publication: ", err)
		err = fmt.Errorf("%w: %w", ErrFamilyRestoreIncomplete, err)
	}
	c.base.store.addressAccess.Lock()
	c.base.store.reservedCount = 0
	c.base.store.addressAccess.Unlock()
	return err
}

// After a store_fakeip IPv6 removal purges the shared cache, an answer or flow
// leased by the retired namespace keeps its identity until the lease ends.
// Only toggles reach this: lookupLocked calls it with no authority and a
// non-empty active namespace. A non-toggle Publish from a non-empty base
// installs an authority, and the empty bootstrap namespace never owns a lease,
// so before a published toggle every current lease is the active namespace's.
func (m *Manager) retiredLeaseLocked(address netip.Addr) (string, uint64, bool) {
	var domain string
	var namespace uint64
	for key, record := range m.protection.byAddress[address] {
		if !record.current || key.namespace == m.active.id {
			continue
		}
		if domain != "" && domain != key.domain {
			return "", m.active.id, false
		}
		domain, namespace = key.domain, key.namespace
	}
	if domain == "" {
		return "", m.active.id, false
	}
	return domain, namespace, true
}
