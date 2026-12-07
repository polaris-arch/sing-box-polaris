//go:build with_wireguard

package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func TestWireGuardEndpointDataPlane(t *testing.T) {
	for _, system := range []bool{false, true} {
		t.Run(fmt.Sprintf("system=%v", system), func(test *testing.T) {
			serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
			require.NoError(test, err)
			clientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
			require.NoError(test, err)
			portReservation, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			require.NoError(test, err)
			serverPort := uint16(portReservation.LocalAddr().(*net.UDPAddr).Port)
			require.NoError(test, portReservation.Close())
			serverAddresses := []netip.Prefix{netip.MustParsePrefix("198.18.17.1/32"), netip.MustParsePrefix("fd17::1/128")}
			clientAddresses := []netip.Prefix{netip.MustParsePrefix("198.18.17.2/32"), netip.MustParsePrefix("fd17::2/128")}
			routedAddress := netip.MustParsePrefix("198.18.17.3/32")
			allowedAddresses := serverAddresses
			if !system {
				allowedAddresses = append(allowedAddresses, routedAddress)
			}
			options := option.Options{
				Endpoints: []option.Endpoint{
					{
						Type: C.TypeWireGuard,
						Tag:  "server",
						Options: &option.WireGuardEndpointOptions{
							MTU: 1280, Address: serverAddresses, Workers: 2,
							PrivateKey: base64.StdEncoding.EncodeToString(serverKey.Bytes()),
							ListenPort: serverPort,
							Peers: []option.WireGuardPeer{{
								PublicKey:  base64.StdEncoding.EncodeToString(clientKey.PublicKey().Bytes()),
								AllowedIPs: clientAddresses,
							}},
						},
					},
					{
						Type: C.TypeWireGuard,
						Tag:  "client",
						Options: &option.WireGuardEndpointOptions{
							System: system, MTU: 1280, Address: clientAddresses, Workers: 2,
							PrivateKey: base64.StdEncoding.EncodeToString(clientKey.Bytes()),
							Peers: []option.WireGuardPeer{{
								Address: "127.0.0.1", Port: serverPort,
								PublicKey:  base64.StdEncoding.EncodeToString(serverKey.PublicKey().Bytes()),
								AllowedIPs: allowedAddresses,
							}},
						},
					},
				},
				Outbounds: []option.Outbound{{Type: C.TypeDirect, Tag: "direct", Options: &option.DirectOutboundOptions{}}},
				Route:     &option.RouteOptions{Final: "direct"},
			}
			if !system {
				// The peer can already have exited when the receiver shuts down.
				// Give each endpoint its own runtime, as in that deployment.
				receiverOptions := options
				receiverOptions.Endpoints = options.Endpoints[:1]
				routedPrefix := badoption.Prefixable(routedAddress)
				receiverOptions.Route = &option.RouteOptions{
					Final: "direct",
					Rules: []option.Rule{{
						Type: C.RuleTypeDefault,
						DefaultOptions: option.DefaultRule{
							RawDefaultRule: option.RawDefaultRule{IPCIDR: []*badoption.Prefixable{&routedPrefix}},
							RuleAction: option.RuleAction{
								Action: C.RuleActionTypeRoute,
								RouteOptions: option.RouteActionOptions{
									Outbound:                     "direct",
									RawRouteOptionsActionOptions: option.RawRouteOptionsActionOptions{OverrideAddress: "127.0.0.1"},
								},
							},
						},
					}},
				}
				options.Endpoints = options.Endpoints[1:]
				receiver := startInstance(test, receiverOptions)
				receiverLease, _, ready, err := receiver.AcquireRuntimeAPI()
				require.NoError(test, err)
				require.True(test, ready)
				receiverLease.Release()
				test.Cleanup(func() {
					started := time.Now()
					err := receiver.Close()
					elapsed := time.Since(started)
					test.Logf("final WireGuard receiver shutdown: %s (%v)", elapsed, err)
					require.NoError(test, err)
					require.Less(test, elapsed, 3*time.Second)
				})
			}
			instance := startInstance(test, options)
			manager := instance.Endpoint()
			lease, _, connected, err := instance.AcquireRuntimeAPI()
			require.NoError(test, err)
			if connected {
				test.Cleanup(lease.Release)
				manager = lease.View().EndpointManager()
			}
			endpoint, loaded := manager.Get("client")
			require.True(test, loaded)
			if system {
				require.True(test, connected, "the system endpoint must start in the runtime graph")
				const actor = "wireguard-test"
				status, err := instance.GetRuntimeConfigStatus(actor, "", "")
				require.NoError(test, err)
				candidate := options
				candidate.Route = &option.RouteOptions{
					Final: "direct",
					Rules: []option.Rule{{
						Type: C.RuleTypeDefault,
						DefaultOptions: option.DefaultRule{
							RawDefaultRule: option.RawDefaultRule{Domain: []string{"unrelated.invalid"}},
							RuleAction: option.RuleAction{
								Action:       C.RuleActionTypeRoute,
								RouteOptions: option.RouteActionOptions{Outbound: "direct"},
							},
						},
					}},
				}
				content, err := json.MarshalContext(globalCtx, candidate)
				require.NoError(test, err)
				plan, err := instance.PlanRuntimeConfig(test.Context(), actor, status.Active, content)
				require.NoError(test, err)
				require.True(test, plan.Applicable, "%+v", plan.Errors)
				result, err := instance.ApplyRuntimeConfig(test.Context(), actor, box.RuntimeConfigApply{
					ContractVersion: plan.ContractVersion, PlanID: plan.PlanID, TransactionID: plan.TransactionID,
					Expected: plan.Expected, CandidateDigest: plan.CandidateDigest, AcceptedImpactDigest: plan.ImpactDigest,
				})
				require.NoError(test, err)
				require.Equal(test, status.Active.Incarnation, result.Active.Incarnation)
				require.Equal(test, status.Active.Revision+1, result.Active.Revision, "%+v", result.Errors)
				active, _, ready, err := instance.AcquireRuntimeAPI()
				require.NoError(test, err)
				require.True(test, ready)
				defer active.Release()
				retained, found := active.View().EndpointManager().Get("client")
				require.True(test, found)
				require.Same(test, endpoint, retained)

				candidate.Endpoints = candidate.Endpoints[:1]
				content, err = json.MarshalContext(globalCtx, candidate)
				require.NoError(test, err)
				plan, err = instance.PlanRuntimeConfig(test.Context(), actor, result.Active, content)
				require.NoError(test, err)
				require.False(test, plan.Applicable)
				require.Len(test, plan.Errors, 1)
				require.Equal(test, "RESTART_REQUIRED", plan.Errors[0].Code)
				require.Equal(test, "endpoints.client", plan.Errors[0].Path)
			}
			for index, address := range serverAddresses {
				networks := []string{"tcp", "udp", "packet"}
				if !system && index == 0 {
					networks = append(networks, "routed-tcp")
				}
				for _, network := range networks {
					test.Run(fmt.Sprintf("ipv6=%v/%s", address.Addr().Is6(), network), func(subtest *testing.T) {
						subtest.Parallel()
						loopback := netip.MustParseAddr("127.0.0.1")
						if index == 1 {
							loopback = netip.IPv6Loopback()
						}
						ctx, cancel := context.WithTimeout(subtest.Context(), 3*time.Second)
						defer cancel()
						if network == "tcp" || network == "routed-tcp" {
							listener, listenErr := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(netip.AddrPortFrom(loopback, 0)))
							require.NoError(subtest, listenErr)
							defer listener.Close()
							listener.SetDeadline(time.Now().Add(3 * time.Second))
							destinationAddress := address.Addr()
							if network == "routed-tcp" {
								// Exercise the normal routing verdict instead of the local
								// endpoint-address path, which has no flow owner here.
								destinationAddress = routedAddress.Addr()
							}
							destination := M.SocksaddrFrom(destinationAddress, uint16(listener.Addr().(*net.TCPAddr).Port))
							client, dialErr := endpoint.DialContext(ctx, "tcp", destination)
							require.NoError(subtest, dialErr)
							defer client.Close()
							server, acceptErr := listener.AcceptTCP()
							require.NoError(subtest, acceptErr)
							defer server.Close()
							client.SetDeadline(time.Now().Add(3 * time.Second))
							server.SetDeadline(time.Now().Add(3 * time.Second))
							payload := bytes.Repeat([]byte("wireguard-encrypted-tcp"), 8192)
							for _, pair := range [][2]net.Conn{{client, server}, {server, client}} {
								result := make(chan error, 1)
								go func() {
									_, writeErr := pair[0].Write(payload)
									result <- writeErr
								}()
								received := make([]byte, len(payload))
								_, readErr := io.ReadFull(pair[1], received)
								require.NoError(subtest, readErr)
								require.Equal(subtest, payload, received)
								require.NoError(subtest, <-result)
							}
							if network == "routed-tcp" {
								// Complete both FINs while the peer can still receive them.
								require.NoError(subtest, server.CloseWrite())
								_, readErr := client.Read(make([]byte, 1))
								require.ErrorIs(subtest, readErr, io.EOF)
								require.NoError(subtest, N.CloseWrite(client))
								_, readErr = server.Read(make([]byte, 1))
								require.ErrorIs(subtest, readErr, io.EOF)
							}
							return
						}
						server, listenErr := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, 0)))
						require.NoError(subtest, listenErr)
						defer server.Close()
						server.SetDeadline(time.Now().Add(3 * time.Second))
						destination := M.SocksaddrFrom(address.Addr(), uint16(server.LocalAddr().(*net.UDPAddr).Port))
						var send func([]byte) (int, error)
						var receive func([]byte) (int, error)
						if network == "udp" {
							client, dialErr := endpoint.DialContext(ctx, "udp", destination)
							require.NoError(subtest, dialErr)
							defer client.Close()
							client.SetDeadline(time.Now().Add(3 * time.Second))
							send, receive = client.Write, client.Read
						} else {
							client, dialErr := endpoint.ListenPacket(ctx, destination)
							require.NoError(subtest, dialErr)
							defer client.Close()
							client.SetDeadline(time.Now().Add(3 * time.Second))
							send = func(payload []byte) (int, error) { return client.WriteTo(payload, destination.UDPAddr()) }
							receive = func(payload []byte) (int, error) {
								count, source, readErr := client.ReadFrom(payload)
								if readErr == nil {
									require.Equal(subtest, destination.String(), source.String())
								}
								return count, readErr
							}
						}
						for _, size := range []int{64, 4096} {
							payload := bytes.Repeat([]byte{0x65}, size)
							request := payload
							if system && size > 1200 {
								request = request[:1200]
							}
							_, writeErr := send(request)
							require.NoError(subtest, writeErr)
							received := make([]byte, 65535)
							count, source, readErr := server.ReadFromUDP(received)
							require.NoError(subtest, readErr)
							require.Equal(subtest, request, received[:count])
							_, writeErr = server.WriteToUDP(payload, source)
							require.NoError(subtest, writeErr)
							count, readErr = receive(received)
							require.NoError(subtest, readErr)
							require.Equal(subtest, payload, received[:count])
						}
					})
				}
			}
		})
	}
}
