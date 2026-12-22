package boxruntime

import (
	"bytes"
	"context"
	stdjson "encoding/json"
	"errors"
	"maps"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"

	"github.com/sagernet/sing-box/adapter/inbound"
	boxService "github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/common/listener"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"

	mdns "github.com/miekg/dns"
)

func runtimeResourceListeners(resources []*runtimeResource) []*listener.Listener {
	var result []*listener.Listener
	for _, resource := range resources {
		for _, component := range resource.components {
			if value, ok := component.inbound.(inbound.RuntimePreparedInbound); ok {
				result = append(result, value.RuntimeListeners()...)
			}
			if value, ok := component.service.(boxService.RuntimePreparedService); ok {
				result = append(result, value.RuntimeListeners()...)
			}
		}
	}
	return result
}

// Stage pauses only replaced/removed ingress. Retained listeners continue to
// admit against the stable current-graph gateway. All physical bind effects
// precede publication and remain owned by the compensation record on failure.
func (s *Box) stageRuntimeIngress(ctx context.Context, g *preparedRuntimeGraph, impacts []RuntimeImpact) error {
	if err := s.reserveRuntimeListeners(g, impacts); err != nil {
		return err
	}
	if err := s.stageRuntimeTun(ctx, g, runtimeAcceptedListenerReconnect(impacts)); err != nil {
		return err
	}
	if g.listenerTransaction == nil {
		return nil
	}
	return runtimeListenerPreparationError(g.listenerTransaction.Stage(ctx))
}

func (s *Box) reserveRuntimeListeners(g *preparedRuntimeGraph, impacts []RuntimeImpact) error {
	current := make(map[*runtimeResource]bool, len(g.resources))
	for _, r := range g.resources {
		current[r] = true
	}
	s.runtime.access.Lock()
	old := append([]*runtimeResource(nil), s.runtime.resources...)
	s.runtime.access.Unlock()
	var replaced, retained []*runtimeResource
	for _, r := range old {
		if current[r] {
			retained = append(retained, r)
		} else {
			replaced = append(replaced, r)
		}
	}
	previous := runtimeResourceListeners(replaced)
	next := runtimeResourceListeners(g.created)
	allowReconnect := runtimeAcceptedListenerReconnect(impacts)
	retireCanary := !allowReconnect && slices.ContainsFunc(impacts, func(impact RuntimeImpact) bool { return impact.retireClientCanary })
	if !retireCanary && len(previous) == 0 && len(next) == 0 {
		return nil
	}
	// Include unchanged occupancy in validation, without pausing its ingress.
	all := append(runtimeResourceListeners(retained), next...)
	if _, err := listener.PlanListenerSet(nil, all); err != nil {
		return runtimeListenerPreparationError(err)
	}
	var transaction *listener.ListenerSetTransaction
	var err error
	if retireCanary {
		// Honor the plan only for the actual removed Direct socket. A dependency
		// change can rebuild listeners even when their declared options match.
		if len(previous) != 1 || len(next) != 0 {
			return errors.New("private canary withdrawal requires exactly one retiring listener")
		}
		for _, resource := range replaced {
			component := resource.components["inbound:np-probe-in"]
			if component == nil {
				continue
			}
			canary, ok := component.inbound.(*direct.Inbound)
			if ok && slices.Contains(canary.RuntimeListeners(), previous[0]) {
				transaction, err = listener.ReserveUDPListenerRetirement(previous[0])
			}
			break
		}
		if transaction == nil && err == nil {
			return errors.New("retiring UDP listener has no private canary owner")
		}
	} else {
		transaction, err = listener.ReserveListenerSet(previous, next, allowReconnect)
	}
	if err != nil {
		return runtimeListenerPreparationError(err)
	}
	g.listenerTransaction = transaction
	return nil
}

func (g *preparedRuntimeGraph) restoreRuntimeListenersWithEffects(candidateAbsent bool) error {
	if g == nil || g.listenerRestoration != nil {
		return nil
	}
	restoreEffects := func() error {
		if !candidateAbsent {
			return errors.New("candidate registration absence remains unknown")
		}
		g.restoreRuntimePreviousEffects()
		return g.postBindError
	}
	if g.listenerTransaction == nil {
		return restoreEffects()
	}
	restoration := g.listenerTransaction.CompensateBeforeActivate(restoreEffects)
	g.listenerRestoration = &restoration
	if !restoration.Restored {
		if restoration.Error != nil {
			return restoration.Error
		}
		return errors.New("previous listener restoration remains unconfirmed")
	}
	return nil
}

func runtimeAcceptedListenerReconnect(impacts []RuntimeImpact) bool {
	for _, impact := range impacts {
		if (impact.Path == "inbounds" || impact.Path == "services" || impact.Path == "endpoints") && impact.ReconnectRequired {
			return true
		}
	}
	return false
}

func (s *Box) recordRuntimeListenerRestoration(record *runtimePlanRecord, g *preparedRuntimeGraph) {
	if g.listenerRestoration == nil {
		return
	}
	restoration := g.listenerRestoration
	s.runtime.access.Lock()
	defer s.runtime.access.Unlock()
	if !restoration.Restored {
		record.operation.Errors = append(record.operation.Errors, RuntimePlanError{Code: "LISTENER_RESTORATION_FAILED", Path: "inbounds", Message: "candidate unpublished; previous physical ingress could not be fully restored"})
	}
	if restoration.LocalReconnect {
		record.operation.Errors = append(record.operation.Errors, RuntimePlanError{Code: "LISTENER_RECONNECT_REQUIRED", Path: "inbounds", Message: "candidate unpublished; local socket handoff interrupted affected sessions"})
	}
}

// Classification grants no OS authority. Typed decode, eligibility, Plan/CAS,
// policy consent, full occupancy reservation and actual bind still run.
func runtimeClientInboundChanges(before, after stdjson.RawMessage, policy uint32) bool {
	return runtimeClientInboundChangesFor(runtime.GOOS, before, after, policy)
}

func runtimeClientInboundChangesFor(platform string, before, after stdjson.RawMessage, policy uint32) bool {
	if policy != 1 {
		return false
	}
	left, lok := runtimeClientInboundInventory(before)
	right, rok := runtimeClientInboundInventory(after)
	if !lok || !rok {
		return false
	}
	withoutCanary := func(items []map[string]stdjson.RawMessage) []map[string]stdjson.RawMessage {
		result := make([]map[string]stdjson.RawMessage, 0, len(items))
		for _, item := range items {
			if runtimeResourceString(item["tag"]) != "np-probe-in" {
				result = append(result, item)
			}
		}
		return result
	}
	for _, items := range [][]map[string]stdjson.RawMessage{left, right} {
		for _, item := range items {
			if runtimeResourceString(item["tag"]) == "np-probe-in" && !runtimeClientCanaryShape(item) {
				return false
			}
		}
	}
	left, right = withoutCanary(left), withoutCanary(right)
	if len(left) != len(right) {
		return false // changing the main carrier has another App owner
	}
	for index, old := range left {
		next := right[index]
		a, _ := stdjson.Marshal(old)
		b, _ := stdjson.Marshal(next)
		if bytes.Equal(a, b) {
			continue
		}
		if runtimeResourceString(old["tag"]) != runtimeResourceString(next["tag"]) {
			return false
		}
		var fields []string
		switch runtimeResourceString(old["tag"]) {
		case "mixed-in":
			if !runtimeClientMixedShape(old) || !runtimeClientMixedShape(next) {
				return false
			}
			fields = []string{"listen", "listen_port"}
		case "tun-in":
			if !runtimeClientTunShape(old, platform) || !runtimeClientTunShape(next, platform) {
				return false
			}
			fields = runtimeClientTunFields
			if platform == "linux" && string(old["linux_resolved_external"]) == "true" {
				// An external owner holds DNS on this device identity; only
				// routing can change while the device stays in place.
				fields = runtimeClientTunRouteFields
			}
			if platform == "windows" {
				// Wintun creates a new adapter under the new name; the old one is
				// suspended first, so the physical transaction covers a rename.
				fields = append([]string{"interface_name"}, fields...)
			}
			if platform == "darwin" {
				// The macOS control is unavailable. Preserve its startup value;
				// a same-shape MTU update does not implement a strict-route toggle.
				fields = append([]string(nil), fields...)
				for i, field := range fields {
					if field == "strict_route" {
						fields = append(fields[:i], fields[i+1:]...)
						break
					}
				}
			}
		default:
			return false
		}
		for _, key := range fields {
			delete(old, key)
			delete(next, key)
		}
		a, _ = stdjson.Marshal(old)
		b, _ = stdjson.Marshal(next)
		if !bytes.Equal(a, b) {
			return false
		}
	}
	return true
}

func runtimeClientInboundInventory(content []byte) ([]map[string]stdjson.RawMessage, bool) {
	if len(content) == 0 {
		return nil, true
	}
	var items []map[string]stdjson.RawMessage
	if stdjson.Unmarshal(content, &items) != nil {
		return nil, false
	}
	seen := make(map[string]bool)
	for _, item := range items {
		tag := runtimeResourceString(item["tag"])
		if item == nil || tag == "" || seen[tag] {
			return nil, false
		}
		seen[tag] = true
	}
	return items, true
}

func runtimeResourceString(value stdjson.RawMessage) string {
	var text string
	_ = stdjson.Unmarshal(value, &text)
	return text
}

func runtimeResourceList(value stdjson.RawMessage) ([]string, bool) {
	var list badoption.Listable[string]
	err := json.Unmarshal(value, &list)
	return list, err == nil
}

func runtimeClientPort(value stdjson.RawMessage) bool {
	var port uint16
	return stdjson.Unmarshal(value, &port) == nil && port != 0
}

func runtimeClientMixedShape(item map[string]stdjson.RawMessage) bool {
	listen := runtimeResourceString(item["listen"])
	return len(item) == 4 && runtimeResourceString(item["type"]) == "mixed" &&
		runtimeResourceString(item["tag"]) == "mixed-in" &&
		(listen == "127.0.0.1" || listen == "::" || listen == "0.0.0.0") && runtimeClientPort(item["listen_port"])
}

func runtimeClientCanaryShape(item map[string]stdjson.RawMessage) bool {
	return len(item) == 5 && runtimeResourceString(item["type"]) == "direct" &&
		runtimeResourceString(item["tag"]) == "np-probe-in" &&
		runtimeResourceString(item["network"]) == "udp" &&
		runtimeResourceString(item["listen"]) == "127.0.0.1" && runtimeClientPort(item["listen_port"])
}

// Called after the client shape check. The live Wintun update cannot cover a
// port change, a new adapter, a different firewall policy or another listener.
func runtimeOnlyChangesTunExclusions(before, after stdjson.RawMessage) bool {
	previous, previousOK := runtimeClientInboundInventory(before)
	next, nextOK := runtimeClientInboundInventory(after)
	if !previousOK || !nextOK || len(previous) != len(next) {
		return false
	}
	changed := false
	for i, old := range previous {
		if runtimeResourceString(old["tag"]) == "tun-in" && string(old["auto_route"]) == "true" {
			changed = !bytes.Equal(old["route_exclude_address"], next[i]["route_exclude_address"])
			delete(old, "route_exclude_address")
			delete(next[i], "route_exclude_address")
		}
		if !maps.EqualFunc(old, next[i], func(a, b stdjson.RawMessage) bool { return bytes.Equal(a, b) }) {
			return false
		}
	}
	return changed
}

func runtimeOnlyAddsClientCanary(before, after stdjson.RawMessage) bool {
	previous, previousOK := runtimeClientInboundInventory(before)
	next, nextOK := runtimeClientInboundInventory(after)
	if !previousOK || !nextOK || len(next) != len(previous)+1 || !runtimeClientCanaryShape(next[len(previous)]) {
		return false
	}
	// The generator appends one canary. With unique tags, an identical prefix
	// proves no existing listener (including a canary) was replaced or removed.
	for index, existing := range previous {
		if !maps.EqualFunc(existing, next[index], func(left, right stdjson.RawMessage) bool {
			return bytes.Equal(left, right)
		}) {
			return false
		}
	}
	return true
}

func runtimeOnlyRemovesClientCanary(before, after map[string]stdjson.RawMessage) bool {
	if !runtimeOnlyAddsClientCanary(after["inbounds"], before["inbounds"]) || !runtimeClientCanaryClosedDNS(before, true) {
		return false
	}
	return !runtimeClientCanaryRuleReference(after["route"]) && !runtimeClientCanaryRuleReference(after["dns"])
}

func runtimeClientCanaryRuleReference(section stdjson.RawMessage) bool {
	if !bytes.Contains(section, []byte(`"np-probe-in"`)) {
		return false
	}
	type rule struct {
		Inbound badoption.Listable[string] `json:"inbound"`
		Rules   []rule                     `json:"rules"`
	}
	var visit func(rule) bool
	visit = func(r rule) bool {
		return slices.Contains(r.Inbound, "np-probe-in") || slices.ContainsFunc(r.Rules, visit)
	}
	var root rule
	return stdjson.Unmarshal(section, &root) != nil || visit(root)
}

func runtimeClientCanaryInbound(item option.Inbound) bool {
	encoded, err := json.MarshalContext(context.Background(), &item)
	var fields map[string]stdjson.RawMessage
	return err == nil && stdjson.Unmarshal(encoded, &fields) == nil && runtimeClientCanaryShape(fields)
}

var (
	runtimeClientTunFields      = []string{"mtu", "address", "auto_route", "dns_mode", "auto_redirect", "strict_route", "udp_mapping", "udp_filtering", "route_exclude_address", "include_mac_address", "exclude_mac_address", "exclude_package", "include_interface"}
	runtimeClientTunRouteFields = []string{"auto_redirect", "strict_route", "route_exclude_address", "include_mac_address", "exclude_mac_address", "include_interface"}
)

func runtimeClientTunShape(item map[string]stdjson.RawMessage, platform string) bool {
	if runtimeResourceString(item["type"]) != "tun" || runtimeResourceString(item["tag"]) != "tun-in" ||
		(platform != "linux" && platform != "windows" && platform != "darwin" && platform != "android" && platform != "ios") {
		return false
	}
	mobile := platform == "android" || platform == "ios"
	// This function classifies geometry only. Actual native authority remains
	// registered V1 + policy1 + captured-dependency/physical-owner preflight.
	// Complete closed inventory from the real client generator. Presence of
	// another TUN feature cannot acquire migration support merely by this tag.
	for key := range item {
		switch key {
		case "type", "tag", "interface_name", "address", "mtu", "auto_route", "dns_mode", "auto_redirect", "strict_route", "udp_mapping", "udp_filtering", "route_exclude_address", "include_mac_address", "exclude_mac_address", "exclude_package", "include_interface", "linux_resolved_external", "platform":
			if mobile && (key == "interface_name" || key == "dns_mode" || key == "auto_redirect" || key == "strict_route" || key == "include_mac_address" || key == "exclude_mac_address" || key == "platform") {
				return false
			}
			if key == "exclude_package" && platform != "android" {
				return false
			}
			// The Linux client's root helper owns resolved DNS on this device.
			if key == "linux_resolved_external" && (platform != "linux" || string(item[key]) != "true") {
				return false
			}
			// Linux forwarding-off fallback: the client captures only local ingress.
			if key == "include_interface" {
				names, ok := runtimeResourceList(item[key])
				if platform != "linux" || !ok || len(names) != 1 || names[0] != "lo" {
					return false
				}
			}
		default:
			return false
		}
	}
	if name := runtimeResourceString(item["interface_name"]); name != "" {
		switch platform {
		case "linux":
			if name != "polaris-tun0" {
				return false
			}
		case "windows":
			if len(name) > 32 {
				return false
			}
			for _, char := range name {
				if !((char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9') || char == '-' || char == '_') {
					return false
				}
			}
		default:
			return false
		}
	}
	autoRoute := string(item["auto_route"]) == "true"
	if mode := runtimeResourceString(item["dns_mode"]); mode != "" && (mode != "hijack" || autoRoute) {
		return false
	}
	if raw := item["platform"]; len(raw) != 0 {
		var outer, proxy map[string]stdjson.RawMessage
		if platform != "darwin" || stdjson.Unmarshal(raw, &outer) != nil || len(outer) != 1 || stdjson.Unmarshal(outer["http_proxy"], &proxy) != nil || len(proxy) != 3 || string(proxy["enabled"]) != "true" || runtimeResourceString(proxy["server"]) != "127.0.0.1" || !runtimeClientPort(proxy["server_port"]) {
			return false
		}
	}
	// Only the real client's fixed IPv6 toggle, not arbitrary subnet editing.
	addresses, addressesOK := runtimeResourceList(item["address"])
	if !addressesOK || len(addresses) < 1 || len(addresses) > 2 {
		return false
	}
	v4 := "172.19.0.1/16"
	if platform == "darwin" {
		v4 = "172.19.0.1/30"
	}
	// iOS currently defaults to /16 too. The existing explicit inet4_address
	// override can project the already-supported fixed /30; no generic subnet
	// editor is enabled by accepting those two exact client values.
	if (addresses[0] != v4 && !(platform == "ios" && addresses[0] == "172.19.0.1/30")) || (len(addresses) == 2 && addresses[1] != "fdfe:dcba:9876::1/126") {
		return false
	}
	if value := item["mtu"]; len(value) != 0 {
		var mtu uint32
		if stdjson.Unmarshal(value, &mtu) != nil || (mtu != 0 && (mtu < 576 || mtu > 65535)) {
			return false
		}
	}
	for _, key := range []string{"auto_route", "strict_route"} {
		if value := item[key]; len(value) != 0 {
			var enabled bool
			if stdjson.Unmarshal(value, &enabled) != nil {
				return false
			}
		}
	}
	mapping, filtering := runtimeResourceString(item["udp_mapping"]), runtimeResourceString(item["udp_filtering"])
	if (mapping != "" || filtering != "") && (mapping != "endpoint_independent" ||
		(filtering != "endpoint_independent" && filtering != "address_dependent" && filtering != "address_and_port_dependent")) {
		return false
	}
	if value := item["route_exclude_address"]; len(value) != 0 {
		exclusions, ok := runtimeResourceList(value)
		if !ok {
			return false
		}
		for _, value := range exclusions {
			prefix, err := netip.ParsePrefix(value)
			if err != nil || prefix.Bits() == 0 || mobile && prefix.Addr().IsLoopback() {
				return false
			}
		}
	}
	if raw := item["exclude_package"]; len(raw) != 0 {
		packages, ok := runtimeResourceList(raw)
		if !ok || len(packages) > 256 {
			return false
		}
		for _, name := range packages {
			if len(name) == 0 || len(name) > 255 || !strings.Contains(name, ".") {
				return false
			}
			for part := range strings.SplitSeq(name, ".") {
				if part == "" {
					return false
				}
				for index, char := range part {
					if !((char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || char == '_' || (index > 0 && char >= '0' && char <= '9')) {
						return false
					}
				}
			}
		}
	}
	macCount := 0
	for _, key := range []string{"include_mac_address", "exclude_mac_address"} {
		if value := item[key]; len(value) != 0 {
			addresses, ok := runtimeResourceList(value)
			if !ok || (len(addresses) != 0 && (platform != "linux" || !autoRoute || string(item["auto_redirect"]) != "true")) {
				return false
			}
			if len(addresses) != 0 {
				macCount++
			}
			for _, value := range addresses {
				if _, err := net.ParseMAC(value); err != nil {
					return false
				}
			}
		}
	}
	if macCount > 1 {
		return false
	}
	if raw := item["auto_redirect"]; len(raw) != 0 && (platform != "linux" || string(raw) != "true" || !autoRoute || macCount != 1) {
		return false
	}
	return true
}

// A direct tag/socket alone does not grant a new general loopback proxy.
func runtimeClientCanaryProblems(ctx context.Context, options option.Options) []RuntimePlanError {
	present := false
	for _, item := range options.Inbounds {
		if item.Tag == "np-probe-in" {
			if !runtimeClientCanaryInbound(item) {
				return []RuntimePlanError{{Code: "RESTART_REQUIRED", Path: "inbounds", Message: "network canary requires its exact UDP loopback shape"}}
			}
			present = true
		}
	}
	if !present {
		return nil
	}
	problem := []RuntimePlanError{{Code: "RESTART_REQUIRED", Path: "inbounds", DependencyPath: []string{"canary.dns_custody"}, Message: "network canary requires the original hijack and terminal REFUSED rule prefix"}}
	encoded, err := json.MarshalContext(ctx, options)
	var root map[string]stdjson.RawMessage
	if err != nil || stdjson.Unmarshal(encoded, &root) != nil || !runtimeClientCanaryClosedDNS(root, false) {
		return problem
	}
	return nil
}

func runtimeClientCanaryClosedDNS(root map[string]stdjson.RawMessage, retiring bool) bool {
	rules := func(raw stdjson.RawMessage) []map[string]stdjson.RawMessage {
		var parent struct {
			Rules []map[string]stdjson.RawMessage
		}
		if stdjson.Unmarshal(raw, &parent) != nil {
			return nil
		}
		return parent.Rules
	}
	tags := func(raw stdjson.RawMessage) bool {
		list, ok := runtimeResourceList(raw)
		return ok && len(list) == 1 && list[0] == "np-probe-in"
	}
	route := rules(root["route"])
	dns := rules(root["dns"])
	if len(route) == 0 || len(dns) == 0 {
		return false
	}
	if !tags(route[0]["inbound"]) || !tags(dns[0]["inbound"]) {
		endpoints, valid := runtimeClientInboundInventory(root["endpoints"])
		if !valid {
			return false
		}
		userspace := make(map[string]bool)
		for _, endpoint := range endpoints {
			switch runtimeResourceString(endpoint["type"]) {
			case C.TypeWireGuard, C.TypeTailscale, C.TypeIKEv2Client, C.TypeOpenConnect, C.TypeOpenVPNClient, C.TypeMASQUEClient:
				if string(endpoint["system"]) != "true" && string(endpoint["system_interface"]) != "true" {
					userspace[runtimeResourceString(endpoint["tag"])] = true
				}
			}
		}
		route = runtimeSkipClientMeshPolicy(route, userspace, false)
		dns = runtimeSkipClientMeshPolicy(dns, userspace, true)
	}
	if len(route) == 0 || len(route[0]) != 2 || !tags(route[0]["inbound"]) || runtimeResourceString(route[0]["action"]) != "hijack-dns" {
		return false
	}
	wifiDomains := make(map[string]bool)
	for index := 0; index < len(dns); index++ {
		rule := dns[index]
		if !tags(rule["inbound"]) || runtimeResourceString(rule["action"]) != "predefined" {
			return false
		}
		if runtimeResourceString(rule["rcode"]) == "REFUSED" && len(rule) == 3 {
			return true
		}
		domains, ok := runtimeResourceList(rule["domain"])
		if !ok || len(domains) != 1 || !strings.HasSuffix(domains[0], C.NetworkCanaryDomainSuffix) {
			return false
		}
		if len(rule["wifi_ssid"]) != 0 {
			domain := domains[0]
			if wifiDomains[domain] || index+1 == len(dns) || !runtimeClientCanarySSIDPair(rule, dns[index+1], domain) {
				return false
			}
			wifiDomains[domain] = true
			index++
			continue
		}
		if retiring {
			// Eligibility of existing files stays unchanged. Automatic
			// retirement requires a positive App canary matcher and known fields.
			for key := range rule {
				switch key {
				case "inbound", "domain", "dns_server_address", "dns_search_domain", "action", "rcode", "answer":
				default:
					return false
				}
			}
		}
		switch runtimeResourceString(rule["rcode"]) {
		case "NOERROR", "NXDOMAIN":
		default:
			return false
		}
	}
	return false
}

func runtimeClientCanarySSIDPair(positive, fallback map[string]stdjson.RawMessage, domain string) bool {
	probe, _ := strings.CutSuffix(domain, C.NetworkCanaryDomainSuffix)
	if len(probe) < 2 || probe[0] != 'p' || strings.IndexFunc(probe[1:], func(c rune) bool { return c < '0' || c > '9' }) >= 0 {
		return false
	}
	queryTypes, _ := runtimeResourceList(positive["query_type"])
	ssids, _ := runtimeResourceList(positive["wifi_ssid"])
	answers, _ := runtimeResourceList(positive["answer"])
	if len(positive) != 7 || len(fallback) != 5 || len(queryTypes) != 1 || queryTypes[0] != "A" ||
		len(ssids) == 0 || slices.Contains(ssids, "") || len(answers) != 1 ||
		runtimeResourceString(positive["rcode"]) != "NOERROR" || runtimeResourceString(fallback["rcode"]) != "SERVFAIL" {
		return false
	}
	for _, key := range []string{"inbound", "domain", "query_type"} {
		a, _ := runtimeResourceList(positive[key])
		b, _ := runtimeResourceList(fallback[key])
		if !slices.Equal(a, b) {
			return false
		}
	}
	if runtimeResourceString(fallback["action"]) != "predefined" {
		return false
	}
	record, _ := mdns.NewRR(answers[0])
	answer, ok := record.(*mdns.A)
	return ok && answer.Hdr.Name == mdns.Fqdn(domain) && answer.Hdr.Class == mdns.ClassINET &&
		answer.A.Equal(net.IPv4(127, 0, 0, 1))
}

// The App puts userspace mesh policy first. A supported rule's positive
// singleton inbound matcher cannot match the separate loopback canary.
func runtimeSkipClientMeshPolicy(rules []map[string]stdjson.RawMessage, endpoints map[string]bool, dns bool) []map[string]stdjson.RawMessage {
	for index, rule := range rules {
		inbound, ok := runtimeResourceList(rule["inbound"])
		if !ok || len(inbound) != 1 || inbound[0] == "np-probe-in" || !endpoints[inbound[0]] {
			return rules[index:]
		}
		switch runtimeResourceString(rule["action"]) {
		case C.RuleActionTypeReject:
			if string(rule["no_drop"]) != "true" ||
				(len(rule["method"]) != 0 && runtimeResourceString(rule["method"]) != C.RuleActionRejectMethodDefault) {
				return rules[index:]
			}
			for key := range rule {
				switch key {
				case "inbound", "action", "method", "no_drop":
				case "ip_cidr":
					if dns {
						return rules[index:]
					}
				default:
					return rules[index:]
				}
			}
		case "", C.RuleActionTypeRoute:
			if dns || runtimeResourceString(rule["outbound"]) != "direct" ||
				len(rule["source_ip_cidr"]) == 0 || len(rule["ip_cidr"]) == 0 || len(rule["network"]) == 0 ||
				(len(rule["port"]) == 0) == (len(rule["port_range"]) == 0) {
				return rules[index:]
			}
			for key := range rule {
				switch key {
				case "inbound", "action", "outbound", "source_ip_cidr", "ip_cidr", "network", "port", "port_range":
				default:
					return rules[index:]
				}
			}
		default:
			return rules[index:]
		}
	}
	return nil
}

// Keep structural handoff refusal distinct from an actual failed native bind.
// This runs for both planning/reservation and staged socket preparation.
func runtimeListenerPreparationError(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := errors.AsType[*listener.PhysicalHandoffError](err); ok {
		return &runtimeListenerHandoffError{cause: err}
	}
	var bind *net.OpError
	if errors.As(err, &bind) && bind.Op == "listen" {
		return &runtimeListenerBindError{cause: err}
	}
	return err
}

type runtimeListenerHandoffError struct{ cause error }

func (e *runtimeListenerHandoffError) Error() string { return "candidate listener requires restart" }
func (e *runtimeListenerHandoffError) Unwrap() error { return e.cause }
func (*runtimeListenerHandoffError) RuntimePlanError() RuntimePlanError {
	return RuntimePlanError{Code: "RESTART_REQUIRED", Path: "inbounds", Message: "exclusive IPv6 listener cannot retain rollback custody for incompatible socket options"}
}

// Preserve the actual cause for ownership/compensation while exposing only a
// fixed path/code to the authenticated transaction result, never bind addresses.
type runtimeListenerBindError struct{ cause error }

func (e *runtimeListenerBindError) Error() string { return "candidate listener bind failed" }
func (e *runtimeListenerBindError) Unwrap() error { return e.cause }
func (*runtimeListenerBindError) RuntimePlanError() RuntimePlanError {
	return RuntimePlanError{Code: "LISTENER_BIND_FAILED", Path: "inbounds", Message: "candidate exclusive listener could not bind; candidate not published"}
}
