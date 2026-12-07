package cachefile

import (
	"encoding/binary"
	"errors"
	"math"

	"github.com/sagernet/bbolt"
)

var bucketOpenConnectHOTP = []byte("openconnect_hotp")

// ReserveOpenConnectHOTP advances the next counter before exposing the current
// counter to the client. Publication and rollback must not undo consumption.
func (c *CacheFile) ReserveOpenConnectHOTP(key [32]byte, minimum uint64) (uint64, error) {
	c.runtimeStrict.Store(true)
	var reserved uint64
	err := c.runtimeUpdate(func(tx *bbolt.Tx) error {
		bucket, err := c.createBucket(tx, bucketOpenConnectHOTP)
		if err != nil {
			return err
		}
		reserved = minimum
		if next := bucket.Get(key[:]); next != nil {
			if len(next) != 8 {
				return errors.New("invalid stored OpenConnect HOTP counter")
			}
			reserved = max(reserved, binary.BigEndian.Uint64(next))
		}
		if reserved == math.MaxUint64 {
			return errors.New("OpenConnect HOTP counter is exhausted")
		}
		return bucket.Put(key[:], binary.BigEndian.AppendUint64(nil, reserved+1))
	})
	return reserved, err
}
