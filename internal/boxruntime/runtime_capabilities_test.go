package boxruntime

import (
	"context"
	"encoding/hex"
	"reflect"
	"runtime"
	"slices"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
)

// Only the fields that Android, iOS and desktop App decoders accept are pinned here.
func TestRuntimeCapabilitiesKeepAppReadContract(t *testing.T) {
	capability := (*Box)(nil).RuntimeCapabilities()
	digest, err := hex.DecodeString(capability.ImplementationManifestDigest)
	if err != nil || len(digest) != 32 {
		t.Fatal("missing bounded implementation digest")
	}
	var protocol *RuntimeFieldCapability
	var handoff bool
	for i, field := range capability.Fields {
		if field.Path == "runtime.protocol" {
			protocol = &capability.Fields[i]
		}
		if field.Path == "services" && field.Variant == "api-loopback-handoff-v1" && field.UpdateClass == "LOCAL_REPLACE" {
			handoff = true
		}
	}
	if protocol == nil || protocol.Variant != "polaris-daily-runtime-v1" || protocol.AdapterVersion != "1" || !reflect.DeepEqual(protocol.Conditions, []string{
		"GetRuntimeCapabilities", "PlanRuntimeConfig", "ApplyRuntimeConfig", "GetRuntimeConfigStatus", "RetryRuntimePersistence", "AcknowledgeRuntimePersistence",
	}) {
		t.Fatal("shared wire contract changed", protocol)
	}
	if !handoff {
		t.Fatal("services path lacks the explicit conditional API variant")
	}
	legacy := (&Box{runtimeEligibilityErrors: []RuntimePlanError{{Code: "PENDING_ADAPTER", Path: "services"}}}).RuntimeCapabilities()
	last := legacy.Fields[len(legacy.Fields)-1]
	if legacy.Enabled || legacy.ImplementationManifestDigest != capability.ImplementationManifestDigest || last.Path != "runtime.instance" || last.Variant != "PENDING_ADAPTER" || !reflect.DeepEqual(last.Conditions, []string{"services"}) {
		t.Fatalf("missing precise legacy reason: %+v", last)
	}
}

func TestRuntimeCapabilitiesReportSystemDeviceHandoff(t *testing.T) {
	fields := (*Box)(nil).RuntimeCapabilities().Fields
	for _, name := range []string{C.TypeWireGuard, C.TypeIKEv2Client, C.TypeOpenVPNClient, C.TypeOpenConnect, C.TypeMASQUEClient} {
		want := "userspace-node-only"
		if C.IsLinux || C.IsDarwin && !C.IsIos || C.IsWindows && (name == C.TypeIKEv2Client || name == C.TypeOpenVPNClient || name == C.TypeOpenConnect) {
			want = "system-device-handoff-requires-explicit-impact-policy"
		}
		index := slices.IndexFunc(fields, func(field RuntimeFieldCapability) bool {
			return field.Path == "endpoints" && field.Variant == name
		})
		if index < 0 || !slices.Contains(fields[index].Conditions, want) {
			t.Fatalf("%s lacks %s", name, want)
		}
	}
}

func TestRuntimeCapabilitiesRetainsIdentityAcrossReadinessAndStop(t *testing.T) {
	f := newRuntimeTestFixture(t, runtimeTestConfig(1080, "example.org"), nil)
	initial := f.box.RuntimeCapabilities()
	if initial.Enabled || initial.Identity.Incarnation == "" {
		t.Fatal("startup owner lost identity")
	}
	f.start(t)
	active := f.box.RuntimeCapabilities()
	if !active.Enabled || active.Identity.Incarnation != initial.Identity.Incarnation {
		t.Fatal("ready graph not enabled")
	}
	f.box.runtime.access.Lock()
	f.box.runtime.preparing = true
	f.box.runtime.access.Unlock()
	busy := f.box.RuntimeCapabilities()
	f.box.runtime.access.Lock()
	f.box.runtime.preparing = false
	f.box.runtime.access.Unlock()
	if !busy.Enabled {
		t.Fatal("temporary transaction admission became a product switch")
	}
	if err := f.box.CloseWithResult(); err != nil {
		t.Fatal(err)
	}
	stopped := f.box.RuntimeCapabilities()
	if stopped.Enabled || stopped.Identity != active.Identity || stopped.ImplementationManifestDigest != active.ImplementationManifestDigest {
		t.Fatal("stopped instance capability/receipt identity is incorrect")
	}
}

func TestRuntimeLegacyCapabilityRequiresActualStartCompletion(t *testing.T) {
	instance := &Box{runtimeEligibilityErrors: []RuntimePlanError{{Code: "PENDING_ADAPTER", Path: "services"}}}
	state := func() string {
		t.Helper()
		capability := instance.RuntimeCapabilities()
		if capability.Enabled {
			t.Fatal("unsupported legacy graph advertised HOT")
		}
		for _, field := range capability.Fields {
			if field.Path == "runtime.instance" {
				return field.Variant
			}
		}
		t.Fatal("missing legacy lifecycle evidence")
		return ""
	}
	if state() != "RUNTIME_STARTING" {
		t.Fatal("unstarted legacy instance claimed ready")
	}
	instance.started.Store(true)
	if state() != "RUNTIME_STARTED_UNSUPPORTED" {
		t.Fatal("started unsupported graph has no explicit truthful state")
	}
	instance.runtimeEligibilityErrors = []RuntimePlanError{{Code: "INITIAL_CONFIG_ENCODING_FAILED", Path: "runtime"}}
	if state() != "RUNTIME_GRAPH_UNAVAILABLE" {
		t.Fatal("unknown eligibility was mistaken for supported legacy admission")
	}
	instance.closeStarted.Store(true)
	if state() != "RUNTIME_STOPPED" {
		t.Fatal("closed legacy instance claimed ready")
	}
}

func TestRuntimeClientTunCapabilityReportsRegisteredMobileBridge(t *testing.T) {
	bridge := func(version int32) adapter.PlatformInterface {
		platform := &clientShapeNativeTunPlatform{clientShapeLegacyTunPlatform: &clientShapeLegacyTunPlatform{}}
		platform.version.Store(version)
		return platform
	}
	for _, goos := range []string{"android", "ios"} {
		if runtimeClientTunCapabilityClass(goos, bridge(1)) != "LOCAL_REPLACE" {
			t.Fatal(goos, "registered V1 original provider not reported")
		}
		for name, platform := range map[string]adapter.PlatformInterface{"absent": nil, "old SDK": &clientShapeLegacyTunPlatform{}, "unregistered or quarantined": bridge(0), "unknown version": bridge(2)} {
			if runtimeClientTunCapabilityClass(goos, platform) != "RUNTIME_UPDATE_UNSPECIFIED" {
				t.Fatal(goos, name, "bridge reported as replaceable")
			}
		}
	}
	for _, goos := range []string{"linux", "windows", "darwin"} {
		if runtimeClientTunCapabilityClass(goos, nil) != "LOCAL_REPLACE" {
			t.Fatal(goos, "desktop local owner report changed")
		}
		// A desktop platform interface or NetworkExtension takes the native
		// path; the report must follow the same registration Plan requires.
		if runtimeClientTunCapabilityClass(goos, bridge(1)) != "LOCAL_REPLACE" {
			t.Fatal(goos, "registered desktop native owner not reported")
		}
		for name, platform := range map[string]adapter.PlatformInterface{"old SDK": &clientShapeLegacyTunPlatform{}, "unregistered or quarantined": bridge(0), "NetworkExtension without bridge": &capabilityNetworkExtensionPlatform{}} {
			if runtimeClientTunCapabilityClass(goos, platform) != "RUNTIME_UPDATE_UNSPECIFIED" {
				t.Fatal(goos, name, "native path reported replaceable while Plan rejects it")
			}
			if runtime.GOOS == goos {
				ctx := service.ContextWith[adapter.PlatformInterface](context.Background(), platform)
				problems := runtimeClientTunDependencyProblems(ctx, option.Options{}, option.Options{}, nil, 1)
				if len(problems) != 1 || problems[0].DependencyPath[0] != "tun.native_fd_settings_owner" {
					t.Fatal(goos, name, "Plan and capability disagree", problems)
				}
			}
		}
	}
	if runtimeClientTunCapabilityClass("freebsd", bridge(1)) != "RUNTIME_UPDATE_UNSPECIFIED" {
		t.Fatal("registration granted TUN replacement without client geometry")
	}

	// The Box reads its own platform at call time; quarantine changes the
	// report but never the build-inventory digest.
	platform := &clientShapeNativeTunPlatform{clientShapeLegacyTunPlatform: &clientShapeLegacyTunPlatform{}}
	platform.version.Store(1)
	instance := &Box{runtime: &runtimeCoordinator{ctx: service.ContextWith[adapter.PlatformInterface](context.Background(), platform)}}
	class := func() (string, string) {
		t.Helper()
		capability := instance.RuntimeCapabilities()
		for _, field := range capability.Fields {
			if field.Path == "inbounds" && field.Variant == runtimeClientTunCapabilityVariant {
				return field.UpdateClass, capability.ImplementationManifestDigest
			}
		}
		t.Fatal("missing client TUN capability")
		return "", ""
	}
	registered, digest := class()
	platform.version.Store(0)
	quarantined, quarantinedDigest := class()
	if registered != runtimeClientTunCapabilityClass(runtime.GOOS, bridge(1)) || quarantined != runtimeClientTunCapabilityClass(runtime.GOOS, bridge(0)) {
		t.Fatal("Box report ignores its registered platform", registered, quarantined)
	}
	if digest != quarantinedDigest || digest != (*Box)(nil).RuntimeCapabilities().ImplementationManifestDigest {
		t.Fatal("runtime registration changed the implementation digest")
	}
}

type capabilityNetworkExtensionPlatform struct{ runtimeTestPlatform }

func (*capabilityNetworkExtensionPlatform) UnderNetworkExtension() bool { return true }
