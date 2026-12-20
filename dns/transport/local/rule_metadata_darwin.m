//go:build darwin && !ios && cgo

#import <Foundation/Foundation.h>

CFDataRef box_dns_service_fields(CFDictionaryRef records) {
    @autoreleasepool {
        NSDictionary *source = (__bridge NSDictionary *)records;
        NSMutableDictionary *selected = [NSMutableDictionary dictionaryWithCapacity:source.count];
        NSArray *fields = @[@"InterfaceName", @"PrimaryInterface", @"PrimaryService", @"DeviceName",
                             @"Type", @"DomainName", @"ServerAddresses", @"SearchDomains", @"SupplementalMatchDomains"];
        for (NSString *key in source) {
            NSDictionary *properties = source[key];
            if (![properties isKindOfClass:[NSDictionary class]]) continue;
            NSMutableDictionary *row = [NSMutableDictionary dictionary];
            for (NSString *field in fields) {
                id value = properties[field];
                if (value) row[field] = value;
            }
            selected[key] = row;
        }
        if (![NSJSONSerialization isValidJSONObject:selected]) return NULL;
        NSData *data = [NSJSONSerialization dataWithJSONObject:selected options:0 error:NULL];
        return data ? CFRetain((__bridge CFDataRef)data) : NULL;
    }
}
