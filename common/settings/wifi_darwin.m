//go:build darwin && !ios && cgo

#import "wifi_darwin.h"

#import <CoreWLAN/CoreWLAN.h>

extern void box_wifi_changed(uintptr_t handle);

@interface BoxWiFiMonitor : NSObject <CWEventDelegate> {
	uintptr_t _handle;
	BOOL _invalidated;
}
@property(nonatomic, readonly) CWWiFiClient *client;
- (BOOL)isInvalidated;
- (BOOL)startWithHandle:(uintptr_t)handle;
- (BOOL)stopWatching;
- (BOOL)close;
@end

@implementation BoxWiFiMonitor

- (instancetype)init {
	self = [super init];
	if (self) {
		_client = [[CWWiFiClient alloc] init];
		if (!_client) {
			return nil;
		}
		_client.delegate = self;
	}
	return self;
}

- (BOOL)startWithHandle:(uintptr_t)handle {
	@synchronized (self) {
		if (_invalidated) {
			return NO;
		}
		_handle = handle;
	}
	const CWEventType events[] = {
		CWEventTypeSSIDDidChange, CWEventTypeBSSIDDidChange,
		CWEventTypeLinkDidChange, CWEventTypePowerDidChange, CWEventTypeModeDidChange,
	};
	for (size_t i = 0; i < sizeof(events) / sizeof(events[0]); i++) {
		if (![_client startMonitoringEventWithType:events[i] error:NULL]) {
			[self stopWatching];
			return NO;
		}
	}
	return YES;
}

- (BOOL)stopWatching {
	BOOL invalidated;
	@synchronized (self) {
		if (!_handle) {
			return YES;
		}
		_handle = 0;
		invalidated = _invalidated;
	}
	return invalidated || [_client stopMonitoringAllEventsAndReturnError:NULL];
}

- (BOOL)close {
	BOOL stopped = [self stopWatching];
	_client.delegate = nil;
	return stopped;
}

- (BOOL)isInvalidated {
	@synchronized (self) {
		return _invalidated;
	}
}

- (void)changed:(BOOL)invalidated {
	// Keep the handle alive until any in-flight call into Go has returned.
	@synchronized (self) {
		if (!_invalidated) {
			_invalidated = invalidated;
			if (_handle) {
				box_wifi_changed(_handle);
			}
		}
	}
}

- (void)ssidDidChangeForWiFiInterfaceWithName:(NSString *)name { [self changed:NO]; }
- (void)bssidDidChangeForWiFiInterfaceWithName:(NSString *)name { [self changed:NO]; }
- (void)linkDidChangeForWiFiInterfaceWithName:(NSString *)name { [self changed:NO]; }
- (void)powerStateDidChangeForWiFiInterfaceWithName:(NSString *)name { [self changed:NO]; }
- (void)modeDidChangeForWiFiInterfaceWithName:(NSString *)name { [self changed:NO]; }
- (void)clientConnectionInterrupted { [self changed:NO]; }
- (void)clientConnectionInvalidated { [self changed:YES]; }
@end

void *box_wifi_open(void) {
	@autoreleasepool {
		return (__bridge_retained void *)[[BoxWiFiMonitor alloc] init];
	}
}

CFDataRef box_wifi_read(void *client) {
	@autoreleasepool {
		BoxWiFiMonitor *monitor = (__bridge BoxWiFiMonitor *)client;
		NSArray<CWInterface *> *interfaces = [monitor.client interfaces];
		if (!interfaces) {
			return NULL;
		}
		// Keep the legacy first SSID/BSSID pair stable across enumeration order changes.
		interfaces = [interfaces sortedArrayUsingComparator:^NSComparisonResult(CWInterface *a, CWInterface *b) {
			return [(a.interfaceName ?: @"") compare:(b.interfaceName ?: @"") options:NSLiteralSearch];
		}];
		NSMutableData *snapshot = [NSMutableData data];
		for (CWInterface *interface in interfaces) {
			box_wifi_association association = {0};
			CWInterfaceMode mode = [interface interfaceMode];
			if (mode == kCWInterfaceModeStation) {
				NSData *ssid = [interface ssidData];
				if (ssid.length > 0 && ssid.length <= sizeof(association.ssid)) {
					NSString *bssid = [interface bssid];
					// Avoid pairing a name and BSSID read on opposite sides of a roam.
					if ([interface interfaceMode] == kCWInterfaceModeStation && [ssid isEqualToData:[interface ssidData]]) {
						association.ssid_length = (uint8_t)ssid.length;
						[ssid getBytes:association.ssid length:ssid.length];
						if (bssid && ![bssid getCString:association.bssid maxLength:sizeof(association.bssid) encoding:NSASCIIStringEncoding]) {
							association.bssid[0] = '\0';
						}
					}
				}
			} else {
				// None also indicates a query error. AP and IBSS modes are not station associations.
				association.not_associated = mode == kCWInterfaceModeHostAP || mode == kCWInterfaceModeIBSS;
			}
			[snapshot appendBytes:&association length:sizeof(association)];
		}
		return (__bridge_retained CFDataRef)snapshot;
	}
}

bool box_wifi_invalidated(void *client) {
	return [(__bridge BoxWiFiMonitor *)client isInvalidated];
}

bool box_wifi_watch(void *client, uintptr_t handle) {
	@autoreleasepool {
		return [(__bridge BoxWiFiMonitor *)client startWithHandle:handle];
	}
}

bool box_wifi_close(void *client) {
	@autoreleasepool {
		BoxWiFiMonitor *monitor = (__bridge_transfer BoxWiFiMonitor *)client;
		return [monitor close];
	}
}
