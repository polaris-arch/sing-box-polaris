package boxruntime

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	protocolOC "github.com/sagernet/sing-box/protocol/openconnect"
	protocolTor "github.com/sagernet/sing-box/protocol/tor"
)

func runtimeNodeReplacementProblems(options option.Options, replaced map[string]bool, current []*runtimeResource, handoffs map[string]runtimeOpenConnectHandoff, torHandoffs map[string]*protocolTor.Outbound) []RuntimePlanError {
	existingEndpoints := make(map[string]bool)
	for _, resource := range current {
		for name, component := range resource.components {
			if component.endpoint != nil {
				existingEndpoints[name] = true
			}
		}
	}
	var problems []RuntimePlanError
	add := func(path, field, reason string) {
		if field != "" {
			problems = append(problems, RuntimePlanError{Code: "RESTART_REQUIRED", Path: path + "." + field, Message: reason})
		}
	}
	for index, node := range options.Outbounds {
		tag := node.Tag
		if tag == "" {
			tag = fmt.Sprint(index)
		}
		if node.Type != C.TypeTor || !replaced["outbound:"+tag] || torHandoffs[tag] != nil {
			continue
		}
		if value, ok := node.Options.(*option.TorOutboundOptions); ok {
			field, reason := protocolTor.RuntimeOverlapProblem(*value)
			add(fmt.Sprintf("outbounds[%d]", index), field, reason)
		}
	}
	for index, node := range options.Endpoints {
		tag := node.Tag
		if tag == "" {
			tag = fmt.Sprint(index)
		}
		name := "endpoint:" + tag
		if !replaced[name] {
			continue
		}
		if node.Type != C.TypeOpenConnect {
			continue
		}
		if value, ok := node.Options.(*option.OpenConnectEndpointOptions); ok {
			field, reason := protocolOC.RuntimeReplacementProblem(*value)
			if _, admitted := handoffs[tag]; admitted && field == "dtls_local_port" {
				next := *value
				next.DTLSLocalPort = 0
				field, reason = protocolOC.RuntimeReplacementProblem(next)
			}
			// A newly added HOTP owner starts from its configured counter. Only reuse
			// of an existing identity needs transfer of the already consumed counter.
			if field == "token.counter" && (!existingEndpoints[name] || handoffs[tag].hotp) {
				continue
			}
			add(fmt.Sprintf("endpoints[%d]", index), field, reason)
		}
	}
	return problems
}

// Replaced Tor outbounds whose process cannot overlap its replacement and
// whose current process can stop first. A newly added tag has no such process.
func runtimeTorHandoffs(policy RuntimeClientImpactPolicyVersion, options option.Options, replaced map[string]bool, current []*runtimeResource) map[string]*protocolTor.Outbound {
	if policy != RuntimeClientImpactPolicyExplicit {
		return nil
	}
	result := make(map[string]*protocolTor.Outbound)
	for index, node := range options.Outbounds {
		tag := node.Tag
		if tag == "" {
			tag = fmt.Sprint(index)
		}
		value, ok := node.Options.(*option.TorOutboundOptions)
		if node.Type != C.TypeTor || !ok || !replaced["outbound:"+tag] {
			continue
		}
		if field, _ := protocolTor.RuntimeOverlapProblem(*value); field == "" {
			continue
		}
		for _, resource := range current {
			if component := resource.components["outbound:"+tag]; component != nil {
				if previous, ok := component.outbound.(*protocolTor.Outbound); ok {
					result[tag] = previous
				}
			}
		}
	}
	return result
}

// The replacement must bootstrap before publication; otherwise the apply is
// aborted and the original process is restored.
func (g *preparedRuntimeGraph) waitRuntimeTorHandoffs(ctx context.Context) error {
	// Cached state bootstraps within seconds; a temporary directory first
	// downloads the consensus.
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	for _, next := range g.runtimeTorReplacements() {
		if err := next.RuntimeWaitBootstrap(ctx); err != nil {
			return err
		}
	}
	return nil
}

// Called by abort. The replacement must release the data directory and
// listeners before the original process starts again.
func (g *preparedRuntimeGraph) restoreRuntimeTorHandoffs() error {
	var closeErr error
	for _, next := range g.runtimeTorReplacements() {
		closeErr = errors.Join(closeErr, next.RuntimeCloseAndWait())
	}
	if closeErr != nil {
		return closeErr
	}
	var result error
	for _, previous := range g.torSuspended {
		result = errors.Join(result, previous.RuntimeRestoreProcess())
	}
	return result
}

func (g *preparedRuntimeGraph) runtimeTorReplacements() []*protocolTor.Outbound {
	var result []*protocolTor.Outbound
	for _, resource := range g.created {
		for _, component := range resource.components {
			if next, ok := component.outbound.(*protocolTor.Outbound); ok && g.torHandoffs[next.Tag()] != nil {
				result = append(result, next)
			}
		}
	}
	return result
}

// An entry without previous admits a fixed DTLS port that no live client
// owns. A serial entry stops the previous client before its replacement starts
// and rebuilds it when the replacement fails, as the Tor handoff does.
type runtimeOpenConnectHandoff struct {
	previous *protocolOC.Endpoint
	path     string
	hotp     bool
	serial   bool
}

func runtimeOpenConnectHandoffs(policy RuntimeClientImpactPolicyVersion, options option.Options, replaced map[string]bool, current, retained []*runtimeResource) map[string]runtimeOpenConnectHandoff {
	if policy != RuntimeClientImpactPolicyExplicit {
		return nil
	}
	currentByTag := make(map[string]*protocolOC.Endpoint)
	oldOwners := make(map[uint16]int)
	for _, value := range runtimeClientEndpointParticipants(current) {
		if endpoint, ok := value.(*protocolOC.Endpoint); ok {
			currentByTag[endpoint.Tag()] = endpoint
		}
	}
	for _, value := range runtimeClientEndpointParticipants(retained) {
		if endpoint, ok := value.(*protocolOC.Endpoint); ok && endpoint.RuntimeFixedDTLSPort() != 0 {
			oldOwners[endpoint.RuntimeFixedDTLSPort()]++
		}
	}
	nextOwners := make(map[uint16]int)
	for _, input := range options.Endpoints {
		if value, ok := input.Options.(*option.OpenConnectEndpointOptions); ok && !value.NoUDP && value.DTLSLocalPort != 0 {
			nextOwners[value.DTLSLocalPort]++
		}
	}
	result := make(map[string]runtimeOpenConnectHandoff)
	for i, input := range options.Endpoints {
		tag := input.Tag
		if tag == "" {
			tag = fmt.Sprint(i)
		}
		previous := currentByTag[tag]
		value, ok := input.Options.(*option.OpenConnectEndpointOptions)
		if !ok || !replaced["endpoint:"+tag] {
			continue
		}
		if previous != nil && previous.RuntimeCanHandoffHOTP(*value) {
			result[tag] = runtimeOpenConnectHandoff{previous: previous, path: fmt.Sprintf("endpoints[%d].token.counter", i), hotp: true}
			continue
		}
		port := value.DTLSLocalPort
		if value.NoUDP || port == 0 || nextOwners[port] != 1 {
			continue
		}
		path := fmt.Sprintf("endpoints[%d].dtls_local_port", i)
		switch {
		case oldOwners[port] == 0:
			result[tag] = runtimeOpenConnectHandoff{path: path}
		case previous == nil || oldOwners[port] != 1 || previous.RuntimeFixedDTLSPort() != port:
		case previous.RuntimeCanHandoffDTLS(*value):
			result[tag] = runtimeOpenConnectHandoff{previous: previous, path: path}
		case previous.RuntimeCanHandoffSystem():
			result[tag] = runtimeOpenConnectHandoff{previous: previous, path: path, serial: true}
		}
	}
	return result
}

func (s *Box) preflightRuntimeNodeReplacements(policy RuntimeClientImpactPolicyVersion, options option.Options, replacementNames runtimeReplacementLookup) ([]RuntimePlanError, []RuntimeImpact, error) {
	s.runtime.access.Lock()
	current := append([]*runtimeResource(nil), s.runtime.resources...)
	var retained []*runtimeResource
	for _, resource := range s.runtime.catalog {
		if resource.networkReady {
			retained = append(retained, resource)
		}
	}
	s.runtime.access.Unlock()
	replaced, err := replacementNames(current)
	if err != nil {
		return nil, nil, err
	}
	handoffs := runtimeOpenConnectHandoffs(policy, options, replaced, current, retained)
	torHandoffs := runtimeTorHandoffs(policy, options, replaced, current)
	var impacts []RuntimeImpact
	for _, handoff := range handoffs {
		if handoff.previous == nil {
			continue
		}
		reason := "fixed DTLS port handoff reconnects this OpenConnect endpoint"
		if handoff.hotp {
			reason = "the changed OpenConnect endpoint authenticates a new session with the next HOTP counter"
		} else if handoff.serial {
			reason = "the OpenConnect client stops before its replacement takes the fixed DTLS port"
		}
		impacts = append(impacts, RuntimeImpact{
			Path:                   handoff.path,
			UpdateClass:            "AFFECTED_RECONNECT",
			Reason:                 reason,
			ReconnectRequired:      true,
			AffectedSessionClasses: []string{"connections using the changed OpenConnect endpoint"},
		})
	}
	for tag := range torHandoffs {
		impacts = append(impacts, RuntimeImpact{
			Path:                   "outbounds." + tag,
			UpdateClass:            "AFFECTED_RECONNECT",
			Reason:                 "the Tor process stops before its replacement starts",
			ReconnectRequired:      true,
			AffectedSessionClasses: []string{"connections using the changed Tor outbound"},
		})
	}
	slices.SortFunc(impacts, func(a, b RuntimeImpact) int { return strings.Compare(a.Path, b.Path) })
	return runtimeNodeReplacementProblems(options, replaced, current, handoffs, torHandoffs), impacts, nil
}

func (s *Box) checkPreparedRuntimeNodeReplacements(g *preparedRuntimeGraph) error {
	if g.initial {
		return nil
	}
	replaced := make(map[string]bool)
	for _, resource := range g.created {
		for name := range resource.components {
			replaced[name] = true
		}
	}
	s.runtime.access.Lock()
	current := append([]*runtimeResource(nil), s.runtime.resources...)
	var retained []*runtimeResource
	for _, resource := range s.runtime.catalog {
		if resource.networkReady {
			retained = append(retained, resource)
		}
	}
	s.runtime.access.Unlock()
	handoffs := runtimeOpenConnectHandoffs(g.clientImpactPolicy, g.options, replaced, current, retained)
	g.torHandoffs = runtimeTorHandoffs(g.clientImpactPolicy, g.options, replaced, current)
	if problems := runtimeNodeReplacementProblems(g.options, replaced, current, handoffs, g.torHandoffs); len(problems) > 0 {
		return &runtimeEndpointRestartRequiredError{detail: problems[0]}
	}
	return nil
}
