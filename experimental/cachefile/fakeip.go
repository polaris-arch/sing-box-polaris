package cachefile

import (
	"bytes"
	"context"
	"maps"
	"net/netip"
	"os"

	"github.com/sagernet/bbolt"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

const fakeipBucketPrefix = "fakeip_"

var (
	bucketFakeIP        = []byte(fakeipBucketPrefix + "address")
	bucketFakeIPDomain4 = []byte(fakeipBucketPrefix + "domain4")
	bucketFakeIPDomain6 = []byte(fakeipBucketPrefix + "domain6")
	keyMetadata         = []byte(fakeipBucketPrefix + "metadata")
)

func (c *CacheFile) FakeIPMetadata() *adapter.FakeIPMetadata {
	var metadata adapter.FakeIPMetadata
	err := c.view(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(bucketFakeIP)
		if bucket == nil {
			return os.ErrNotExist
		}
		metadataBinary := bucket.Get(keyMetadata)
		if len(metadataBinary) == 0 {
			return os.ErrInvalid
		}
		return metadata.UnmarshalBinary(metadataBinary)
	})
	if err != nil {
		return nil
	}
	return &metadata
}

func (c *CacheFile) FakeIPSaveMetadata(metadata *adapter.FakeIPMetadata) error {
	c.pendingAccess.Lock()
	added := c.pending.fakeIPMetadata == nil
	copyMetadata := *metadata
	c.pending.fakeIPMetadata = &copyMetadata
	c.enqueueLocked(added, 0)
	c.pendingAccess.Unlock()
	return c.FlushFakeIP(context.Background())
}

func putFakeIPMetadata(tx *bbolt.Tx, metadata *adapter.FakeIPMetadata) error {
	bucket, err := tx.CreateBucketIfNotExists(bucketFakeIP)
	if err != nil {
		return err
	}
	metadataBinary, err := metadata.MarshalBinary()
	if err != nil {
		return err
	}
	return bucket.Put(keyMetadata, metadataBinary)
}

func (c *CacheFile) FakeIPStore(address netip.Addr, domain string) error {
	c.queueFakeIP(address, domain)
	return c.FlushFakeIP(context.Background())
}

func (c *CacheFile) FakeIPStoreAsync(address netip.Addr, domain string, logger logger.Logger) {
	c.queueFakeIP(address, domain)
}

func (c *CacheFile) queueFakeIP(address netip.Addr, domain string) {
	oldDomain, loaded := c.FakeIPLoad(address)
	c.pendingAccess.Lock()
	defer c.pendingAccess.Unlock()
	if loaded {
		if address.Is4() {
			c.pending.fakeIPAddress4[oldDomain] = netip.Addr{}
		} else {
			c.pending.fakeIPAddress6[oldDomain] = netip.Addr{}
		}
	}
	pendingDomain, pendingLoaded := c.pending.fakeIPDomain[address]
	c.pending.fakeIPDomain[address] = domain
	if address.Is4() {
		c.pending.fakeIPAddress4[domain] = address
	} else {
		c.pending.fakeIPAddress6[domain] = address
	}
	c.enqueueLocked(!pendingLoaded, len(domain)-len(pendingDomain))
}

func putFakeIP(tx *bbolt.Tx, address netip.Addr, domain string) error {
	bucket, err := tx.CreateBucketIfNotExists(bucketFakeIP)
	if err != nil {
		return err
	}
	addressBytes := address.AsSlice()
	oldDomain := bucket.Get(addressBytes)
	err = bucket.Put(addressBytes, []byte(domain))
	if err != nil {
		return err
	}
	if address.Is4() {
		bucket, err = tx.CreateBucketIfNotExists(bucketFakeIPDomain4)
	} else {
		bucket, err = tx.CreateBucketIfNotExists(bucketFakeIPDomain6)
	}
	if err != nil {
		return err
	}
	if oldDomain != nil && bytes.Equal(bucket.Get(oldDomain), addressBytes) {
		err = bucket.Delete(oldDomain)
		if err != nil {
			return err
		}
	}
	return bucket.Put([]byte(domain), addressBytes)
}

func (c *CacheFile) FakeIPLoad(address netip.Addr) (string, bool) {
	c.pendingAccess.RLock()
	domain, cached := c.pending.fakeIPDomain[address]
	if !cached && c.writing != nil {
		domain, cached = c.writing.fakeIPDomain[address]
	}
	c.pendingAccess.RUnlock()
	if cached {
		return domain, true
	}
	_ = c.view(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(bucketFakeIP)
		if bucket == nil {
			return nil
		}
		domain = string(bucket.Get(address.AsSlice()))
		return nil
	})
	return domain, domain != ""
}

func (p *pendingWrites) fakeIPAddress(domain string, isIPv6 bool) (netip.Addr, bool) {
	if isIPv6 {
		address, loaded := p.fakeIPAddress6[domain]
		return address, loaded
	}
	address, loaded := p.fakeIPAddress4[domain]
	return address, loaded
}

func (c *CacheFile) FakeIPLoadDomain(domain string, isIPv6 bool) (netip.Addr, bool) {
	c.pendingAccess.RLock()
	address, cached := c.pending.fakeIPAddress(domain, isIPv6)
	if !cached && c.writing != nil {
		address, cached = c.writing.fakeIPAddress(domain, isIPv6)
	}
	c.pendingAccess.RUnlock()
	if cached {
		return address, address.IsValid()
	}
	_ = c.view(func(tx *bbolt.Tx) error {
		var bucket *bbolt.Bucket
		if isIPv6 {
			bucket = tx.Bucket(bucketFakeIPDomain6)
		} else {
			bucket = tx.Bucket(bucketFakeIPDomain4)
		}
		if bucket == nil {
			return nil
		}
		address = M.AddrFromIP(bucket.Get([]byte(domain)))
		return nil
	})
	return address, address.IsValid()
}

func (c *CacheFile) FakeIPReset() error {
	c.flushAccess.Lock()
	defer c.flushAccess.Unlock()
	c.pendingAccess.Lock()
	for _, domain := range c.pending.fakeIPDomain {
		c.pending.count--
		c.pending.size -= len(domain)
	}
	clear(c.pending.fakeIPDomain)
	clear(c.pending.fakeIPAddress4)
	clear(c.pending.fakeIPAddress6)
	if c.pending.fakeIPMetadata != nil {
		c.pending.fakeIPMetadata = nil
		c.pending.count--
	}
	c.pendingAccess.Unlock()
	return c.batch(func(tx *bbolt.Tx) error {
		for _, bucketName := range [][]byte{bucketFakeIP, bucketFakeIPDomain4, bucketFakeIPDomain6} {
			if tx.Bucket(bucketName) == nil {
				continue
			}
			err := tx.DeleteBucket(bucketName)
			if err != nil {
				return err
			}
		}
		return nil
	})
}

// fakeIPFamilyImage is the exact pre-commit metadata and, when purged, IPv6 data.
type fakeIPFamilyImage struct {
	metadata []byte
	purged   bool
	address6 map[string][]byte
	domain6  map[string][]byte
}

// FakeIPCommitFamilyChange writes admitted fake-IP data and the new metadata in
// one transaction. purgeIPv6 also deletes every IPv6 mapping, including queued
// ones. A failed transaction changes nothing and restores the queue. The undo
// restores the exact previous metadata and IPv6 image for an aborted publication.
func (c *CacheFile) FakeIPCommitFamilyChange(metadata *adapter.FakeIPMetadata, purgeIPv6 bool) (func() error, error) {
	c.flushAccess.Lock()
	defer c.flushAccess.Unlock()
	c.pendingAccess.Lock()
	writing := c.pending
	c.writing = writing
	c.pending = newPendingWrites()
	c.pendingAccess.Unlock()
	// The new metadata supersedes a queued one; purged IPv6 data is never written.
	filtered := *writing
	filtered.fakeIPMetadata = nil
	dropped := newPendingWrites()
	dropped.fakeIPMetadata = writing.fakeIPMetadata
	if purgeIPv6 {
		filtered.fakeIPDomain = make(map[netip.Addr]string, len(writing.fakeIPDomain))
		for address, domain := range writing.fakeIPDomain {
			if address.Is4() {
				filtered.fakeIPDomain[address] = domain
			} else {
				dropped.fakeIPDomain[address] = domain
			}
		}
		maps.Copy(dropped.fakeIPAddress6, writing.fakeIPAddress6)
	}
	var previous fakeIPFamilyImage
	err := c.fakeIPUpdate(func(tx *bbolt.Tx) error {
		previous = captureFakeIPFamilyImage(tx, purgeIPv6)
		if purgeIPv6 {
			if err := purgeFakeIP6(tx); err != nil {
				return err
			}
		}
		if err := c.writePending(tx, &filtered); err != nil {
			return err
		}
		return putFakeIPMetadata(tx, metadata)
	})
	c.pendingAccess.Lock()
	if err != nil {
		c.restoreFakeIPLocked(writing)
	}
	c.writing = nil
	c.pendingAccess.Unlock()
	if err != nil {
		return nil, err
	}
	return func() error { return c.undoFakeIPFamilyChange(previous, dropped) }, nil
}

func (c *CacheFile) fakeIPUpdate(fn func(*bbolt.Tx) error) error {
	// A database retained by runtime views must not take the legacy reset path.
	if c.runtimeStrict.Load() {
		return c.runtimeUpdate(fn)
	}
	return c.update(fn)
}

func isFakeIP6Key(key []byte) bool {
	return len(key) == 16 && !bytes.Equal(key, keyMetadata)
}

func captureFakeIPFamilyImage(tx *bbolt.Tx, purgeIPv6 bool) fakeIPFamilyImage {
	image := fakeIPFamilyImage{purged: purgeIPv6}
	bucket := tx.Bucket(bucketFakeIP)
	if bucket != nil {
		image.metadata = bytes.Clone(bucket.Get(keyMetadata))
	}
	if !purgeIPv6 {
		return image
	}
	image.address6 = make(map[string][]byte)
	image.domain6 = make(map[string][]byte)
	if bucket != nil {
		_ = bucket.ForEach(func(key, value []byte) error {
			if isFakeIP6Key(key) {
				image.address6[string(key)] = bytes.Clone(value)
			}
			return nil
		})
	}
	if bucket = tx.Bucket(bucketFakeIPDomain6); bucket != nil {
		_ = bucket.ForEach(func(key, value []byte) error {
			image.domain6[string(key)] = bytes.Clone(value)
			return nil
		})
	}
	return image
}

func purgeFakeIP6(tx *bbolt.Tx) error {
	if bucket := tx.Bucket(bucketFakeIP); bucket != nil {
		var keys [][]byte
		_ = bucket.ForEach(func(key, _ []byte) error {
			if isFakeIP6Key(key) {
				keys = append(keys, bytes.Clone(key))
			}
			return nil
		})
		for _, key := range keys {
			if err := bucket.Delete(key); err != nil {
				return err
			}
		}
	}
	if tx.Bucket(bucketFakeIPDomain6) != nil {
		return tx.DeleteBucket(bucketFakeIPDomain6)
	}
	return nil
}

// The restored queue is admitted only after the durable image is back, so a
// queued IPv6 mapping can never be flushed under metadata without IPv6.
func (c *CacheFile) undoFakeIPFamilyChange(previous fakeIPFamilyImage, dropped *pendingWrites) error {
	c.flushAccess.Lock()
	defer c.flushAccess.Unlock()
	err := c.fakeIPUpdate(func(tx *bbolt.Tx) error {
		bucket, err := tx.CreateBucketIfNotExists(bucketFakeIP)
		if err != nil {
			return err
		}
		if previous.metadata == nil {
			err = bucket.Delete(keyMetadata)
		} else {
			err = bucket.Put(keyMetadata, previous.metadata)
		}
		if err != nil || !previous.purged {
			return err
		}
		for key, value := range previous.address6 {
			if err = bucket.Put([]byte(key), value); err != nil {
				return err
			}
		}
		if len(previous.domain6) == 0 {
			return nil
		}
		if bucket, err = tx.CreateBucketIfNotExists(bucketFakeIPDomain6); err != nil {
			return err
		}
		for key, value := range previous.domain6 {
			if err = bucket.Put([]byte(key), value); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	c.pendingAccess.Lock()
	c.restoreFakeIPLocked(dropped)
	c.pendingAccess.Unlock()
	return nil
}
