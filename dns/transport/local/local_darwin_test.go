//go:build darwin

package local

import (
	"cmp"
	"context"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns/transport/local/systemconfig"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"

	mDNS "github.com/miekg/dns"
)

type ruleInterfaceMonitor struct {
	tun.DefaultInterfaceMonitor
	device control.Interface
	owned  []string
}

func (m *ruleInterfaceMonitor) DefaultInterface() *control.Interface { return &m.device }
func (m *ruleInterfaceMonitor) MyInterfaces() []string               { return m.owned }

type ruleNetworkManager struct {
	adapter.NetworkManager
	device     adapter.NetworkInterface
	interfaces []adapter.NetworkInterface
}

func (m *ruleNetworkManager) DefaultNetworkInterface() *adapter.NetworkInterface {
	return &m.device
}

func (m *ruleNetworkManager) NetworkInterfaces() []adapter.NetworkInterface { return m.interfaces }

func TestSystemRuleMetadata(t *testing.T) {
	monitor := &ruleInterfaceMonitor{device: control.Interface{Name: "en0", Index: 3}}
	transport := &Transport{interfaceMonitor: monitor}
	original := loadRuleMetadata
	t.Cleanup(func() { loadRuleMetadata = original })
	name, scope := "en0", 3
	nativeReads := 0
	config := &systemconfig.Config{
		Servers: []M.Socksaddr{M.SocksaddrFrom(netip.MustParseAddr("192.0.2.1"), 53)},
		Search:  []string{"first.example."},
	}
	loadRuleMetadata = func(_ *darwinRuleMetadata, interfaceName string, index int, _ logger.Logger) *systemconfig.Config {
		nativeReads++
		if interfaceName != name || index != scope {
			t.Fatalf("resolver scope = %q/%d, want %q/%d", interfaceName, index, name, scope)
		}
		return config
	}
	if !slices.Equal(transport.ServerAddresses(), []netip.Addr{config.Servers[0].Addr}) ||
		!slices.Equal(transport.SearchDomains(), config.Search) {
		t.Fatal("native DNS rule metadata missing")
	}
	environment := transport.Environment()
	config.Search = []string{"second.example."}
	if slices.Equal(transport.Environment(), environment) || !slices.Equal(transport.SearchDomains(), config.Search) {
		t.Fatal("same-interface DNS search change did not update the cache and rule")
	}
	environment = transport.Environment()
	config.Servers[0].Addr = netip.MustParseAddr("2001:db8::53")
	if slices.Equal(transport.Environment(), environment) || transport.ServerAddresses()[0] != config.Servers[0].Addr {
		t.Fatal("same-interface DNS address change did not update the cache and rule")
	}
	platform := &ruleNetworkManager{device: adapter.NetworkInterface{
		Interface:        monitor.device,
		DNSServers:       []string{"127.0.0.1", "::1"},
		DNSSearchDomains: []string{"host.example"},
	}}
	transport.networkManager = platform
	monitor.owned = []string{"utun9"}
	readsBeforeHost := nativeReads
	if !slices.Equal(transport.ServerAddresses(), []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.IPv6Loopback()}) ||
		!slices.Equal(transport.SearchDomains(), []string{"host.example."}) {
		t.Fatal("matching host did not provide DNS rule metadata")
	}
	platform.device.Index++
	if len(transport.ServerAddresses()) != 0 || len(transport.SearchDomains()) != 0 {
		t.Fatal("host metadata from the wrong interface index was used")
	}
	platform.device.Index = monitor.device.Index
	monitor.owned = []string{"en0"}
	if len(transport.ServerAddresses()) != 0 || len(transport.SearchDomains()) != 0 {
		t.Fatal("owned interface exposed DNS rule metadata")
	}
	if environment := transport.Environment(); len(environment) < 2 || !slices.Equal(environment[:2], []string{"en0", "3"}) {
		t.Fatalf("owned interface identity missing from environment: %v", environment)
	}
	if nativeReads != readsBeforeHost {
		t.Fatal("native metadata was read while an owned interface was active")
	}
	monitor.owned = []string{"utun9"}
	platform.device.DNSSearchDomains = nil
	if _, incomplete := transport.CanaryServerAddresses(); incomplete {
		t.Fatal("verified servers require no search domain evidence")
	}
	if _, incomplete := transport.CanarySearchDomains(); !incomplete {
		t.Fatal("host server evidence cannot prove an empty search field")
	}
	platform.device.DNSServers = []string{"192.0.2.1", "not-an-address"}
	platform.device.DNSSearchDomains = []string{"host.example"}
	if addresses, incomplete := transport.CanaryServerAddresses(); !incomplete || len(addresses) != 1 {
		t.Fatalf("partial address sample = %v, incomplete = %t", addresses, incomplete)
	}
	if _, incomplete := transport.CanarySearchDomains(); incomplete {
		t.Fatal("verified search domains require no server address evidence")
	}

	transport.interfaceMonitor = nil
	name, scope = "", 0
	transport.ServerAddresses()
	if nativeReads != readsBeforeHost+1 {
		t.Fatal("missing interface did not use native unscoped metadata")
	}
	config = &systemconfig.Config{RuleServersKnown: true, RuleSearchKnown: true}
	if environment := transport.Environment(); len(environment) != 0 {
		t.Fatalf("attested empty DNS metadata changed the unscoped environment: %v", environment)
	}
	if err := transport.close(); err != nil {
		t.Fatal(err)
	}
	if len(transport.Environment()) != 0 || len(transport.ServerAddresses()) != 0 || len(transport.SearchDomains()) != 0 {
		t.Fatal("closed transport still exposed DNS rule metadata")
	}
	if addresses, incomplete := transport.CanaryServerAddresses(); len(addresses) != 0 || !incomplete {
		t.Fatalf("closed native server addresses = %v, incomplete = %t", addresses, incomplete)
	}
	if search, incomplete := transport.CanarySearchDomains(); len(search) != 0 || !incomplete {
		t.Fatalf("closed native search domains = %v, incomplete = %t", search, incomplete)
	}
}

func TestPublishedDarwinDNS(t *testing.T) {
	const (
		physical     = "en0"
		server       = "192.0.2.53"
		search       = "corp.example"
		stateService = "State:/Network/Service/network"
		setupService = "Setup:/Network/Service/network"
		globalIPv6   = "State:/Network/Global/IPv6"
		otherState   = "State:/Network/Service/other"
		otherSetup   = "Setup:/Network/Service/other"
	)
	dns := darwinServiceState{ServerAddresses: []string{server}, SearchDomains: []string{search}}
	wantServers := []M.Socksaddr{M.SocksaddrFrom(netip.MustParseAddr(server), 53)}
	primary := darwinServiceState{PrimaryInterface: physical, PrimaryService: "network"}
	interfaceState := darwinServiceState{InterfaceName: physical}
	interfaceSetup := darwinServiceState{DeviceName: physical, Type: "Ethernet"}
	records := map[string]darwinServiceState{
		"State:/Network/Global/IPv4": primary,
		globalIPv6:                   primary,
		"State:/Network/Global/DNS":  dns,
		stateService + "/IPv4":       interfaceState,
		stateService + "/IPv6":       interfaceState,
		stateService + "/DNS":        dns,
		setupService + "/DNS":        dns,
		setupService + "/Interface":  interfaceSetup,
	}
	differentSearch := darwinServiceState{ServerAddresses: []string{server}, SearchDomains: []string{"other.example"}}
	explicitEmpty := darwinServiceState{ServerAddresses: []string{}, SearchDomains: []string{}}
	for _, testCase := range []struct {
		name             string
		changes          map[string]darwinServiceState
		wantServers      []M.Socksaddr
		wantSearch       []string
		wantEmptyServers bool
		wantEmptySearch  bool
	}{
		{
			name:        "same physical service",
			wantServers: wantServers,
			wantSearch:  []string{search + "."},
		},
		{
			name: "service scope mismatch",
			changes: map[string]darwinServiceState{
				stateService + "/IPv4": {InterfaceName: "en1"},
				stateService + "/IPv6": {InterfaceName: "en1"},
			},
		},
		{
			name: "different primary services",
			changes: map[string]darwinServiceState{
				globalIPv6: {PrimaryInterface: physical, PrimaryService: "other"},
			},
		},
		{
			name: "another active service on the physical interface",
			changes: map[string]darwinServiceState{
				otherState + "/IPv4":      interfaceState,
				otherState + "/DNS":       dns,
				otherSetup + "/Interface": interfaceSetup,
			},
		},
		{
			name: "tunnel service",
			changes: map[string]darwinServiceState{
				setupService + "/Interface": {DeviceName: physical, Type: "VPN"},
			},
		},
		{
			name: "search domains disagree independently",
			changes: map[string]darwinServiceState{
				stateService + "/DNS": differentSearch,
				setupService + "/DNS": differentSearch,
			},
			wantServers: wantServers,
		},
		{
			name: "both publications explicitly empty",
			changes: map[string]darwinServiceState{
				"State:/Network/Global/DNS": explicitEmpty,
				stateService + "/DNS":       explicitEmpty,
				setupService + "/DNS":       {},
			},
			wantEmptyServers: true,
			wantEmptySearch:  true,
		},
		{
			name: "omitted fields do not corroborate empty fields",
			changes: map[string]darwinServiceState{
				"State:/Network/Global/DNS": {ServerAddresses: []string{}},
				stateService + "/DNS":       {SearchDomains: []string{}},
				setupService + "/DNS":       {},
			},
		},
		{
			name: "service search domain fallback remains relevant",
			changes: map[string]darwinServiceState{
				"State:/Network/Global/DNS": explicitEmpty,
				stateService + "/DNS":       {ServerAddresses: []string{}, SearchDomains: []string{}, DomainName: search},
				setupService + "/DNS":       {},
			},
			wantEmptyServers: true,
		},
		{
			name: "global search domain fallback remains relevant",
			changes: map[string]darwinServiceState{
				"State:/Network/Global/DNS": {SearchDomains: []string{}, DomainName: search},
				stateService + "/DNS":       explicitEmpty,
				setupService + "/DNS":       {},
			},
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			testRecords := maps.Clone(records)
			maps.Copy(testRecords, testCase.changes)
			config := publishedDNS(testRecords, physical)
			if config == nil {
				config = &systemconfig.Config{}
			}
			if !slices.Equal(config.Servers, testCase.wantServers) {
				t.Errorf("servers = %v, want %v", config.Servers, testCase.wantServers)
			}
			if !slices.Equal(config.Search, testCase.wantSearch) {
				t.Errorf("search domains = %v, want %v", config.Search, testCase.wantSearch)
			}
			if config.RuleServersKnown != (len(testCase.wantServers) > 0 || testCase.wantEmptyServers) ||
				config.RuleSearchKnown != (len(testCase.wantSearch) > 0 || testCase.wantEmptySearch) {
				t.Errorf("unexpected completeness: servers=%t search=%t", config.RuleServersKnown, config.RuleSearchKnown)
			}
		})
	}
}

// "localhost" is answered by the mDNSResponder daemon itself.

func requireMDNSResponder(t *testing.T) {
	t.Helper()
	socketPath := cmp.Or(os.Getenv(mdnsResponderSocketEnv), mdnsResponderSocketPath)
	conn, err := net.DialTimeout("unix", socketPath, time.Second)
	if err != nil {
		t.Skipf("mDNSResponder not reachable at %s: %v", socketPath, err)
	}
	conn.Close()
}

func systemExchangeForTest(ctx context.Context, transport *Transport, message *mDNS.Msg) (*mDNS.Msg, error) {
	done := make(chan struct{})
	var (
		response *mDNS.Msg
		err      error
	)
	transport.systemExchangeAsync(ctx, message, func(callbackResponse *mDNS.Msg, callbackErr error) {
		response = callbackResponse
		err = callbackErr
		close(done)
	})
	<-done
	return response, err
}

func TestSystemQueryPhysicalInterface(t *testing.T) {
	const query = "resolver.example."
	physical := control.Interface{Name: "en0", Index: 7, Flags: net.FlagUp}
	for _, link := range []C.InterfaceType{C.InterfaceTypeWIFI, C.InterfaceTypeCellular, C.InterfaceTypeEthernet} {
		t.Run(link.String(), func(t *testing.T) {
			transport := &Transport{
				physicalScopeOnly: true,
				interfaceMonitor:  &ruleInterfaceMonitor{device: physical},
				networkManager: &ruleNetworkManager{interfaces: []adapter.NetworkInterface{
					{Interface: physical, Type: link},
				}},
			}
			if index, err := transport.systemQueryInterface(query); err != nil || index != uint32(physical.Index) {
				t.Fatalf("query interface = %d, %v, want %d", index, err, physical.Index)
			}
		})
	}
	for _, testCase := range []struct {
		name, interfaceName string
		index               int
		flags               net.Flags
		owned               []string
		link                C.InterfaceType
	}{
		{name: "zero index", interfaceName: "en0", flags: net.FlagUp},
		{name: "negative index", interfaceName: "en0", index: -1, flags: net.FlagUp},
		{name: "owned interface", interfaceName: "en0", index: 7, flags: net.FlagUp, owned: []string{"en0"}},
		{name: "other utun", interfaceName: "utun8", index: 7, flags: net.FlagUp},
		{name: "loopback", interfaceName: "lo0", index: 7, flags: net.FlagUp | net.FlagLoopback},
		{name: "inactive", interfaceName: "en0", index: 7},
		{name: "unknown type", interfaceName: "en0", index: 7, flags: net.FlagUp, link: C.InterfaceTypeOther},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			iface := control.Interface{Name: testCase.interfaceName, Index: testCase.index, Flags: testCase.flags}
			transport := &Transport{
				physicalScopeOnly: true,
				interfaceMonitor:  &ruleInterfaceMonitor{device: iface, owned: testCase.owned},
				networkManager: &ruleNetworkManager{interfaces: []adapter.NetworkInterface{
					{Interface: iface, Type: testCase.link},
				}},
			}
			if index, err := transport.systemQueryInterface(query); err == nil || index != 0 {
				t.Fatalf("query interface = %d, %v, want rejection", index, err)
			}
		})
	}
	transport := &Transport{physicalScopeOnly: true}
	if index, err := transport.systemQueryInterface("printer.local."); err != nil || index != 0 {
		t.Fatalf("mDNS query interface = %d, %v, want unscoped multicast", index, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	message := new(mDNS.Msg).SetQuestion(query, mDNS.TypeA)
	if response, err := systemExchangeForTest(ctx, transport, message); response != nil || err == nil || transport.system.stopCtx != nil {
		t.Fatalf("query without a physical interface reached the system resolver or returned success: %v, %v", response, err)
	}
	transport.interfaceMonitor = &ruleInterfaceMonitor{device: physical}
	transport.networkManager = &ruleNetworkManager{interfaces: []adapter.NetworkInterface{
		{Interface: control.Interface{Name: "en1", Index: physical.Index, Flags: net.FlagUp}, Type: C.InterfaceTypeWIFI},
		{Interface: control.Interface{Name: physical.Name, Index: physical.Index + 1, Flags: net.FlagUp}, Type: C.InterfaceTypeWIFI},
	}}
	if index, err := transport.systemQueryInterface(query); err == nil || index != 0 {
		t.Fatalf("query accepted a mismatched path snapshot: %d, %v", index, err)
	}
	transport.physicalScopeOnly = false
	transport.interfaceMonitor = nil
	if index, err := transport.systemQueryInterface(query); err != nil || index != 0 {
		t.Fatalf("query outside the packet tunnel = %d, %v, want legacy unscoped resolver", index, err)
	}
}

func TestSystemExchangeLoopback(t *testing.T) {
	requireMDNSResponder(t)
	transport := &Transport{}
	defer transport.system.close()
	for _, testCase := range []struct {
		qtype    uint16
		expected net.IP
	}{
		{mDNS.TypeA, net.IPv4(127, 0, 0, 1)},
		{mDNS.TypeAAAA, net.IPv6loopback},
	} {
		message := new(mDNS.Msg)
		message.SetQuestion("localhost.", testCase.qtype)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		response, err := systemExchangeForTest(ctx, transport, message)
		cancel()
		if err != nil {
			t.Fatalf("%s localhost: %v", mDNS.TypeToString[testCase.qtype], err)
		}
		if response.Id != message.Id {
			t.Fatalf("%s response id %d != request id %d", mDNS.TypeToString[testCase.qtype], response.Id, message.Id)
		}
		if !response.Response {
			t.Fatalf("%s response flag not set", mDNS.TypeToString[testCase.qtype])
		}
		var found bool
		for _, answer := range response.Answer {
			switch record := answer.(type) {
			case *mDNS.A:
				found = found || record.A.Equal(testCase.expected)
			case *mDNS.AAAA:
				found = found || record.AAAA.Equal(testCase.expected)
			}
		}
		if !found {
			t.Fatalf("%s localhost: expected %s in answer, got %v", mDNS.TypeToString[testCase.qtype], testCase.expected, response.Answer)
		}
	}
}

func TestSystemExchangeNoData(t *testing.T) {
	requireMDNSResponder(t)
	transport := &Transport{}
	defer transport.system.close()
	message := new(mDNS.Msg)
	// localhost has no MX record, so the daemon reports NoSuchRecord.
	message.SetQuestion("localhost.", mDNS.TypeMX)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	response, err := systemExchangeForTest(ctx, transport, message)
	if err != nil {
		t.Fatalf("MX localhost: %v", err)
	}
	if response.Rcode != mDNS.RcodeSuccess {
		t.Fatalf("MX localhost: rcode %s, want NOERROR", mDNS.RcodeToString[response.Rcode])
	}
	if len(response.Answer) != 0 {
		t.Fatalf("MX localhost: expected no answers, got %v", response.Answer)
	}
}

func TestSystemExchangeCancel(t *testing.T) {
	requireMDNSResponder(t)
	transport := &Transport{}
	defer transport.system.close()
	message := new(mDNS.Msg)
	message.SetQuestion("localhost.", mDNS.TypeA)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	_, err := systemExchangeForTest(ctx, transport, message)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected error for cancelled context")
	}
	if elapsed > time.Second {
		t.Fatalf("cancellation too slow: %s", elapsed)
	}
}

func TestSystemExchangeConcurrent(t *testing.T) {
	requireMDNSResponder(t)
	transport := &Transport{}
	defer transport.system.close()
	var waitGroup sync.WaitGroup
	errors := make(chan error, 16)
	for i := range 16 {
		qtype := mDNS.TypeA
		if i%2 == 1 {
			qtype = mDNS.TypeAAAA
		}
		waitGroup.Go(func() {
			message := new(mDNS.Msg)
			message.SetQuestion("localhost.", qtype)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			response, exchangeErr := systemExchangeForTest(ctx, transport, message)
			if exchangeErr != nil {
				errors <- exchangeErr
				return
			}
			if len(response.Answer) == 0 {
				errors <- context.DeadlineExceeded
			}
		})
	}
	waitGroup.Wait()
	close(errors)
	for exchangeErr := range errors {
		t.Fatal("concurrent query failed: ", exchangeErr)
	}
	transport.system.queryAccess.Lock()
	pendingCount := len(transport.system.queries)
	transport.system.queryAccess.Unlock()
	if pendingCount != 0 {
		t.Fatalf("expected no pending queries after completion, got %d", pendingCount)
	}
}
