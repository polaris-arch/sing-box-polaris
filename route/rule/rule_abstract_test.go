package rule

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
	"go4.org/netipx"
)

type fakeRuleSet struct {
	matched bool
}

func (f *fakeRuleSet) Name() string {
	return "fake-rule-set"
}

func (f *fakeRuleSet) StartContext(context.Context, *adapter.HTTPStartContext) error {
	return nil
}

func (f *fakeRuleSet) Metadata() adapter.RuleSetMetadata {
	return adapter.RuleSetMetadata{}
}

func (f *fakeRuleSet) ExtractIPSet() []*netipx.IPSet {
	return nil
}

func (f *fakeRuleSet) IncRef() {}

func (f *fakeRuleSet) DecRef() {}

func (f *fakeRuleSet) Cleanup() {}

func (f *fakeRuleSet) RegisterCallback(adapter.RuleSetUpdateCallback) *list.Element[adapter.RuleSetUpdateCallback] {
	return nil
}

func (f *fakeRuleSet) UnregisterCallback(*list.Element[adapter.RuleSetUpdateCallback]) {}

func (f *fakeRuleSet) Close() error {
	return nil
}

func (f *fakeRuleSet) Match(*adapter.InboundContext) bool {
	return f.matched
}

func (f *fakeRuleSet) String() string {
	return "fake-rule-set"
}

type fakeRuleItem struct {
	matched bool
}

func (f *fakeRuleItem) Match(*adapter.InboundContext) bool {
	return f.matched
}

func (f *fakeRuleItem) String() string {
	return "fake-rule-item"
}

func newRuleSetOnlyRule(ruleSetMatched bool, invert bool) *DefaultRule {
	ruleSetItem := &RuleSetItem{
		setList: []adapter.RuleSet{&fakeRuleSet{matched: ruleSetMatched}},
	}
	return &DefaultRule{
		ruleSetItem: ruleSetItem,
		allItems:    []RuleItem{ruleSetItem},
		invert:      invert,
	}
}

func newSingleItemRule(matched bool) *DefaultRule {
	item := &fakeRuleItem{matched: matched}
	return &DefaultRule{
		items:    []RuleItem{item},
		allItems: []RuleItem{item},
	}
}

func TestAbstractDefaultRule_RuleSetOnly_InvertFalse(t *testing.T) {
	t.Parallel()
	require.True(t, newRuleSetOnlyRule(true, false).Match(&adapter.InboundContext{}))
	require.False(t, newRuleSetOnlyRule(false, false).Match(&adapter.InboundContext{}))
}

func TestAbstractDefaultRule_RuleSetOnly_InvertTrue(t *testing.T) {
	t.Parallel()
	require.False(t, newRuleSetOnlyRule(true, true).Match(&adapter.InboundContext{}))
	require.True(t, newRuleSetOnlyRule(false, true).Match(&adapter.InboundContext{}))
}

func TestAbstractLogicalRule_And_WithRuleSetInvert(t *testing.T) {
	t.Parallel()
	testCases := []struct {
		name          string
		aMatched      bool
		ruleSetBMatch bool
		expected      bool
	}{
		{
			name:          "A true B true",
			aMatched:      true,
			ruleSetBMatch: true,
			expected:      false,
		},
		{
			name:          "A true B false",
			aMatched:      true,
			ruleSetBMatch: false,
			expected:      true,
		},
		{
			name:          "A false B true",
			aMatched:      false,
			ruleSetBMatch: true,
			expected:      false,
		},
		{
			name:          "A false B false",
			aMatched:      false,
			ruleSetBMatch: false,
			expected:      false,
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			logicalRule := &abstractLogicalRule{
				mode: C.LogicalTypeAnd,
				rules: []adapter.HeadlessRule{
					newSingleItemRule(testCase.aMatched),
					newRuleSetOnlyRule(testCase.ruleSetBMatch, true),
				},
			}
			require.Equal(t, testCase.expected, logicalRule.Match(&adapter.InboundContext{}))
		})
	}
}

func TestUnavailableProcessRuleSetNeverProvesInverse(t *testing.T) {
	owner := headlessDefaultRule(t, func(r *abstractDefaultRule) {
		addOtherItem(r, NewProcessItem([]string{"worker"}))
	})
	domain := headlessDefaultRule(t, func(r *abstractDefaultRule) {
		addDestinationAddressItem(t, r, []string{"known.example"}, nil)
	})
	for _, candidate := range []struct {
		name         string
		set          adapter.RuleSet
		invert       bool
		known, other bool
	}{
		{"mixed", newLocalRuleSetForTest("mixed", owner, domain), false, true, false},
		{"inverted mixed", newRemoteRuleSetForTest("mixed", owner, domain), true, false, !C.IsIos},
		{"inverted single", newLocalRuleSetForTest("owner", owner), true, !C.IsIos, !C.IsIos},
		{"inverse logical", newLocalRuleSetForTest("logic", headlessLogicalRule(C.LogicalTypeAnd, true, owner, domain)), false, !C.IsIos, true},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			build := func(r *abstractDefaultRule) {
				r.invert = candidate.invert
				addRuleSetItem(r, &RuleSetItem{setList: []adapter.RuleSet{candidate.set}})
			}
			for _, matcher := range []adapter.HeadlessRule{routeRuleForTest(build), dnsRuleForTest(build)} {
				for input, expected := range map[string]bool{"known.example": candidate.known, "other.example": candidate.other} {
					metadata := testMetadata(input)
					require.Equal(t, expected, matcher.Match(&metadata), input)
					require.False(t, metadata.OwnerPredicateInverted)
				}
			}
		})
	}
}

func TestInvertedProcessAfterLocalLookup(t *testing.T) {
	if C.IsAndroid || C.IsIos {
		t.Skip("desktop process lookup")
	}
	if C.IsLinux {
		for _, item := range []RuleItem{NewUserIDItem([]int32{501}), NewUserItem([]string{"worker"})} {
			build := func(r *abstractDefaultRule) {
				r.invert = true
				addOtherItem(r, item)
			}
			for _, matcher := range []adapter.HeadlessRule{routeRuleForTest(build), dnsRuleForTest(build)} {
				m := testMetadata("known.example")
				m.Network = N.NetworkUDP
				require.True(t, matcher.Match(&m), "forwarded traffic did not use local lookup")
				m.ProcessLookupLevel = adapter.ProcessLookupOwner
				require.False(t, matcher.Match(&m), "local lookup failed")
				m.ProcessInfo = &adapter.ConnectionOwner{UserId: -1}
				require.False(t, matcher.Match(&m))
				m.ProcessInfo = &adapter.ConnectionOwner{UserId: 502}
				_, byID := item.(*UserIdItem)
				require.Equal(t, byID, matcher.Match(&m))
				m.ProcessInfo = &adapter.ConnectionOwner{UserId: 502, UserName: "other"}
				require.True(t, matcher.Match(&m))
			}
		}
	}
	pathRegex, err := NewProcessPathRegexItem([]string{"worker$"})
	require.NoError(t, err)
	for _, item := range []RuleItem{NewProcessItem([]string{"worker"}), NewProcessPathItem([]string{"/bin/worker"}), pathRegex} {
		owner := headlessDefaultRule(t, func(r *abstractDefaultRule) { addOtherItem(r, item) })
		inverse := headlessLogicalRule(C.LogicalTypeOr, true, owner)
		build := func(r *abstractDefaultRule) {
			addRuleSetItem(r, &RuleSetItem{setList: []adapter.RuleSet{newLocalRuleSetForTest("owner", inverse)}})
		}
		direct := func(r *abstractDefaultRule) {
			r.invert = true
			addOtherItem(r, item)
		}
		merged := func(r *abstractDefaultRule) {
			r.invert = true
			addRuleSetItem(r, &RuleSetItem{setList: []adapter.RuleSet{newLocalRuleSetForTest("owner", owner)}})
		}
		for _, matcher := range []adapter.HeadlessRule{routeRuleForTest(build), dnsRuleForTest(build), routeRuleForTest(direct), dnsRuleForTest(merged)} {
			forwarded := testMetadata("known.example")
			require.True(t, matcher.Match(&forwarded))
			for _, tc := range []struct {
				info *adapter.ConnectionOwner
				want bool
			}{
				{nil, false},
				{&adapter.ConnectionOwner{UserId: 501}, false},
				{&adapter.ConnectionOwner{ProcessPaths: []string{"/bin/worker"}}, false},
				{&adapter.ConnectionOwner{ProcessPaths: []string{"/bin/other"}}, true},
			} {
				metadata := testMetadata("known.example")
				metadata.ProcessLookupLevel = adapter.ProcessLookupPath
				metadata.ProcessInfo = tc.info
				require.Equal(t, tc.want, matcher.Match(&metadata), "%s owner=%+v", item, tc.info)
				require.False(t, metadata.OwnerPredicateInverted)
			}
		}
	}
}

func TestLegacyDNSOwnerAlternatives(t *testing.T) {
	if C.IsAndroid || C.IsIos {
		t.Skip("desktop process lookup")
	}
	unknown := headlessDefaultRule(t, func(r *abstractDefaultRule) {
		r.invert = true
		addOtherItem(r, NewProcessItem([]string{"worker"}))
	})
	domain := headlessDefaultRule(t, func(r *abstractDefaultRule) {
		addDestinationAddressItem(t, r, []string{"node.example"}, nil)
	})
	address := dnsRuleForTest(func(r *abstractDefaultRule) {
		addDestinationIPCIDRItem(t, r, []string{"192.0.2.0/24"})
	})
	for _, order := range [][]adapter.HeadlessRule{{unknown, domain}, {domain, unknown}} {
		set := dnsRuleForTest(func(r *abstractDefaultRule) {
			addRuleSetItem(r, &RuleSetItem{setList: []adapter.RuleSet{newLocalRuleSetForTest("nodes", order...)}})
		})
		for _, choice := range []adapter.HeadlessRule{headlessLogicalRule(C.LogicalTypeOr, false, order...), set} {
			r := &LogicalDNSRule{mode: C.LogicalTypeAnd, rules: []adapter.HeadlessRule{choice, address}}
			m := testMetadata("node.example")
			m.ProcessLookupLevel = adapter.ProcessLookupPath
			m.ProcessInfo = &adapter.ConnectionOwner{UserId: 501}
			require.True(t, r.LegacyPreMatch(&m))
			require.NotZero(t, m.DeferredIPCIDRMatchGroups)
			require.False(t, m.OwnerPredicateUnknown, "%T", choice)
		}
	}
}

type androidOwnerFinderForTest struct{ adapter.PlatformInterface }

func (androidOwnerFinderForTest) UsePlatformConnectionOwnerFinder() bool { return true }

func TestAndroidPlatformOwnerPredicates(t *testing.T) {
	if !C.IsAndroid {
		t.Skip("Android platform owner finder")
	}
	ctx := service.ContextWith[adapter.PlatformInterface](context.Background(), androidOwnerFinderForTest{})
	uidOnly := &adapter.ConnectionOwner{UserId: 10123}
	packages := &adapter.ConnectionOwner{UserId: 10123, PackageNames: []string{"test.one", "test.two"}}
	executable := &adapter.ConnectionOwner{UserId: 10123, ProcessPaths: []string{"/bin/worker"}}
	for _, tc := range []struct {
		condition          string
		owner              *adapter.ConnectionOwner
		positive, negative bool
	}{
		{`{"package_name":"test.one"}`, nil, false, false},
		{`{"user_id":0}`, nil, false, false},
		{`{"user_id":0}`, &adapter.ConnectionOwner{UserId: 0}, true, false},
		{`{"user_id":10123}`, uidOnly, true, false},
		{`{"user_id":10124}`, uidOnly, false, true},
		{`{"package_name_regex":"^test"}`, uidOnly, false, false},
		{`{"package_name":"test.two"}`, packages, true, false},
		{`{"package_name":"test.other"}`, packages, false, true},
		{`{"process_name":"worker"}`, packages, false, false},
		{`{"process_path_regex":"worker$"}`, packages, false, false},
		{`{"process_path":"/bin/worker"}`, packages, false, false},
		{`{"process_path":"C:worker.exe"}`, packages, false, false},
		{`{"process_path":"C:worker.exe"}`, executable, false, true},
		{`{"process_path":["C:worker.exe","test.two"]}`, packages, true, false},
		{`{"process_path":"android"}`, packages, false, true},
		{`{"process_path":"C:\\bin\\worker.exe"}`, packages, false, false},
		{`{"process_path":"\\\\host\\share\\worker.exe"}`, packages, false, false},
		{`{"process_path":"test.two"}`, packages, true, false},
		{`{"process_path":"test.other"}`, packages, false, true},
		{`{"process_path":["/bin/worker","test.two"]}`, packages, true, false},
		{`{"process_path":["/bin/worker","test.other"]}`, packages, false, false},
		{`{"process_name":"worker"}`, executable, true, false},
		{`{"process_path":"/bin/other"}`, executable, false, true},
	} {
		t.Run(tc.condition, func(t *testing.T) {
			var routeOptions option.DefaultRule
			var dnsOptions option.DefaultDNSRule
			require.NoError(t, routeOptions.UnmarshalJSONContext(ctx, []byte(tc.condition)))
			require.NoError(t, dnsOptions.UnmarshalJSONContext(ctx, []byte(tc.condition)))
			for _, invert := range []bool{false, true} {
				routeOptions.Invert, dnsOptions.Invert = invert, invert
				routeRule, err := NewDefaultRule(ctx, nil, routeOptions)
				require.NoError(t, err)
				dnsRule, err := NewDefaultDNSRule(ctx, nil, dnsOptions, false)
				require.NoError(t, err)
				want := tc.positive
				if invert {
					want = tc.negative
				}
				for _, matcher := range []adapter.HeadlessRule{routeRule, dnsRule} {
					m := adapter.InboundContext{ProcessInfo: tc.owner}
					require.Equal(t, want, matcher.Match(&m), "%s inverse=%v owner=%+v", tc.condition, invert, tc.owner)
					require.False(t, m.OwnerPredicateInverted)
				}
			}
		})
	}
	path := filepath.Join(t.TempDir(), "android-owner.srs")
	var data bytes.Buffer
	source := option.PlainRuleSet{Rules: []option.HeadlessRule{{
		Type:           C.RuleTypeDefault,
		DefaultOptions: option.DefaultHeadlessRule{ProcessName: []string{"worker"}},
	}}}
	require.NoError(t, srs.Write(&data, source, C.RuleSetVersionCurrent))
	require.NoError(t, os.WriteFile(path, data.Bytes(), 0o600))
	local := &LocalRuleSet{ctx: ctx, tag: "local", fileFormat: C.RuleSetFormatBinary}
	require.NoError(t, local.reloadFile(path))
	remote, err := NewRemoteRuleSet(ctx, nil, "remote", option.RuleSet{Format: C.RuleSetFormatSource})
	require.NoError(t, err)
	defer remote.Close()
	require.NoError(t, remote.loadBytesContext(ctx, []byte(`{"version":4,"rules":[{"process_name":["worker"]},{"domain":["known.example"]}]}`)))
	for _, set := range []adapter.RuleSet{local, remote} {
		outer := routeRuleForTest(func(r *abstractDefaultRule) {
			addRuleSetItem(r, &RuleSetItem{setList: []adapter.RuleSet{set}})
		})
		matcher := headlessLogicalRule(C.LogicalTypeAnd, true, outer)
		m := testMetadata("other.example")
		m.ProcessInfo = packages
		require.False(t, matcher.Match(&m), set.Name())
		require.False(t, m.OwnerPredicateInverted)
	}
}
