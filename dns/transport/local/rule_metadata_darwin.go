//go:build darwin && !ios && cgo

package local

/*
#cgo LDFLAGS: -framework SystemConfiguration -framework Foundation
#include <SystemConfiguration/SystemConfiguration.h>
#include <stdatomic.h>
#include <stdlib.h>

CFDataRef box_dns_service_fields(CFDictionaryRef records);

// The dispatch callback only invalidates the cache. Its context has an OS-owned
// reference, including while queued callbacks finish after the Go transport closes.
typedef struct {
	SCDynamicStoreRef store;
	CFArrayRef patterns;
	atomic_uint refs;
	atomic_bool dirty;
	bool watching;
} box_dns_store;

static const void *box_dns_retain(const void *p) {
	box_dns_store *s = (box_dns_store *)p;
	atomic_fetch_add(&s->refs, 1);
	return p;
}
static void box_dns_release(const void *p) {
	box_dns_store *s = (box_dns_store *)p;
	if (atomic_fetch_sub(&s->refs, 1) == 1) free(s);
}
static void box_dns_changed(SCDynamicStoreRef store, CFArrayRef keys, void *p) {
	atomic_store(&((box_dns_store *)p)->dirty, true);
}
static box_dns_store *box_dns_open(void) {
	box_dns_store *s = calloc(1, sizeof(*s));
	if (!s) return NULL;
	atomic_init(&s->refs, 1);
	atomic_init(&s->dirty, true);
	SCDynamicStoreContext ctx = {0, s, box_dns_retain, box_dns_release, NULL};
	s->store = SCDynamicStoreCreate(NULL, CFSTR("local DNS rule metadata"), box_dns_changed, &ctx);
	if (!s->store) { box_dns_release(s); return NULL; }
	const void *keys[] = {
		CFSTR("^State:/Network/Global/(DNS|IPv4|IPv6)$"),
		CFSTR("^State:/Network/Service/[^/]+/(DNS|IPv4|IPv6)$"),
		CFSTR("^Setup:/Network/Service/[^/]+/(DNS|Interface)$")
	};
	s->patterns = CFArrayCreate(NULL, keys, 3, &kCFTypeArrayCallBacks);
	if (!s->patterns) { CFRelease(s->store); box_dns_release(s); return NULL; }
	s->watching = SCDynamicStoreSetNotificationKeys(s->store, NULL, s->patterns) &&
		SCDynamicStoreSetDispatchQueue(s->store, dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0));
	return s;
}
static bool box_dns_dirty(box_dns_store *s) { return atomic_exchange(&s->dirty, false); }
static CFDataRef box_dns_snapshot(box_dns_store *s) {
	CFDictionaryRef records = SCDynamicStoreCopyMultiple(s->store, NULL, s->patterns);
	if (!records) return NULL;
	CFDataRef data = box_dns_service_fields(records);
	CFRelease(records);
	return data;
}
static bool box_dns_close(box_dns_store *s) {
	bool stopped = !s->watching || SCDynamicStoreSetDispatchQueue(s->store, NULL);
	CFRelease(s->store);
	CFRelease(s->patterns);
	box_dns_release(s);
	return stopped;
}
*/
import "C"

import (
	"encoding/json"
	"errors"
	"sync"
	"time"
	"unsafe"

	"github.com/sagernet/sing-box/dns/transport/local/systemconfig"
	"github.com/sagernet/sing/common/logger"
)

type darwinRuleMetadata struct {
	mu       sync.Mutex
	store    *C.box_dns_store
	name     string
	index    int
	config   *systemconfig.Config
	lastRead time.Time
	readOK   bool
}

func (m *darwinRuleMetadata) configuration(name string, index int, log logger.Logger) *systemconfig.Config {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.store == nil && (m.lastRead.IsZero() || time.Since(m.lastRead) >= 5*time.Second) {
		m.store = C.box_dns_open()
	}
	dirty := m.store != nil && bool(C.box_dns_dirty(m.store))
	if m.config != nil && m.name == name && m.index == index && !dirty &&
		(m.readOK && m.store != nil && bool(m.store.watching) || time.Since(m.lastRead) < 5*time.Second) {
		return m.config
	}
	m.name, m.index, m.lastRead = name, index, time.Now()
	m.config = unknownRuleConfiguration
	m.readOK = false
	if m.store != nil {
		data := C.box_dns_snapshot(m.store)
		if data != 0 {
			defer C.CFRelease(C.CFTypeRef(data))
			length := C.CFDataGetLength(data)
			if length > 0 && length <= 4<<20 {
				buffer := unsafe.Slice((*byte)(unsafe.Pointer(C.CFDataGetBytePtr(data))), int(length))
				var records map[string]darwinServiceState
				if err := json.Unmarshal(buffer, &records); err == nil {
					m.config = publishedDNS(records, name)
					m.readOK = true
				} else if log != nil {
					log.Debug("invalid system DNS service snapshot")
				}
			}
		}
	}
	return m.config
}

func (m *darwinRuleMetadata) reset() {
	m.mu.Lock()
	m.config = nil
	m.lastRead = time.Time{}
	m.mu.Unlock()
}

func (m *darwinRuleMetadata) close() error {
	if m.store != nil && !bool(C.box_dns_close(m.store)) {
		return errors.New("could not stop DNS service notifications")
	}
	return nil
}
