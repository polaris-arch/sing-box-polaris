package main

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
)

func nativePositiveInteger(value any) (int64, bool) {
	number, present := value.(json.Number)
	if !present {
		return 0, false
	}
	integer, err := number.Int64()
	return integer, err == nil && integer > 0
}

func nativeArchiveMember(archive, pin map[string]any, name string) bool {
	_, exact := nativePositiveInteger(pin["bytes"])
	return exact && pin["member"] == name && archive["members"].(map[string]any)[archive["root"].(string)+"/"+name] == pin["sha256"]
}

func nativeTagSet(value string) map[string]bool {
	result := make(map[string]bool)
	for tag := range strings.SplitSeq(value, ",") {
		result[tag] = true
	}
	return result
}

func verifyNativeTLSModules(row map[string]any, capabilities tlsCapabilities) error {
	graph := row["buildGraph"].(map[string]any)
	expected := make(map[string]tlsModule, len(capabilities.Modules))
	for _, module := range capabilities.Modules {
		expected[module.Path] = module
	}
	producer := make(map[string]tlsModule, len(expected))
	for _, key := range []string{"normalModules", "localReplacements"} {
		for _, item := range graph[key].([]any) {
			module := item.(map[string]any)
			path := module["module"].(string)
			if _, linked := expected[path]; !linked {
				continue
			}
			if _, exists := producer[path]; exists {
				return fmt.Errorf("duplicate actual producer uTLS module")
			}
			entry := nativeTLSModule(module)
			if replacement, exists := module["replacement"]; exists {
				converted := nativeTLSModule(replacement.(map[string]any))
				entry.Replace = &converted
			}
			producer[path] = entry
		}
	}
	if !reflect.DeepEqual(producer, expected) {
		return fmt.Errorf("producer uTLS module graph differs from source-owned direct pins")
	}

	return nil
}

func nativeTLSModule(module map[string]any) tlsModule {
	return tlsModule{Path: module["module"].(string), Version: module["version"].(string), Sum: module["h1"].(string)}
}
