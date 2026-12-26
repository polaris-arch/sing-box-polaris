//go:build with_quic

package hysteria2

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/httpclient"
	"github.com/sagernet/sing-box/internal/runtimeingresstest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	nativeHysteria2 "github.com/sagernet/sing-quic/hysteria2"
)

func ingressTLSOptions(t *testing.T) *option.InboundTLSOptions {
	t.Helper()
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"}, NotBefore: time.Unix(0, 0), NotAfter: time.Unix(4102444800, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(bytes.NewReader(make([]byte, 1024)), template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return &option.InboundTLSOptions{Enabled: true, Certificate: []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}, Key: []string{string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))}}
}

func TestRuntimeQUICConstructorAndPrepareRemainPrivate(t *testing.T) {
	f := runtimeingresstest.NewFixture()
	ctx, scope := runtimeingresstest.Construction(f)
	defer scope.Close()
	options := option.Hysteria2InboundOptions{TLS: ingressTLSOptions(t)}
	member, err := NewInbound(ctx, nil, log.NewNOPFactory().Logger(), "in", options)
	if err != nil {
		t.Fatal(err)
	}
	prepared := member.(inbound.RuntimePreparedInbound)
	for _, stage := range []adapter.StartStage{adapter.StartStateInitialize, adapter.StartStateStart, adapter.StartStateStart} {
		if err := prepared.PrepareRuntime(stage, scope); err != nil {
			t.Fatal(err)
		}
	}
	for _, l := range prepared.RuntimeListeners() {
		if l.RuntimeStatus().Phase != "inert" {
			t.Fatal("private preparation activated physical listener")
		}
	}
	if f.GraphAcquires.Load() != 0 || f.SourceAcquires.Load() != 0 {
		t.Fatal("private preparation admitted a request")
	}
}

func TestRuntimeRealmRejectsBeforeRemoteDependencies(t *testing.T) {
	f := runtimeingresstest.NewFixture()
	ctx, scope := runtimeingresstest.Construction(f)
	defer scope.Close()
	options := option.Hysteria2InboundOptions{TLS: ingressTLSOptions(t), Realm: &option.Hysteria2InboundRealm{}}
	// No HTTP client manager or DNS router is installed. Staged Realm rejection
	// must precede dependency construction and any remote activation attempt.
	if _, err := NewInbound(ctx, nil, log.NewNOPFactory().Logger(), "in", options); err == nil {
		t.Fatal("Realm entered unsupported staged activation")
	}
	if f.GraphAcquires.Load() != 0 || f.SourceAcquires.Load() != 0 {
		t.Fatal("Realm rejection admitted traffic")
	}
}

func TestRealmPacketQUICCarrierKeepsSelectedPeerAndObfuscation(t *testing.T) {
	for _, spec := range []struct {
		name  string
		codec func() quic.PacketCodec
	}{
		{"salamander", func() quic.PacketCodec { return nativeHysteria2.NewSalamanderCodec([]byte("test")) }},
		{"gecko", func() quic.PacketCodec { return nativeHysteria2.NewGeckoCodec([]byte("test"), 64, 128) }},
	} {
		t.Run(spec.name, func(t *testing.T) {
			loopback := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
			receiver, err := net.ListenUDP("udp4", loopback)
			if err != nil {
				t.Fatal(err)
			}
			defer receiver.Close()
			sender, err := net.ListenUDP("udp4", loopback)
			if err != nil {
				t.Fatal(err)
			}
			defer sender.Close()
			carrier, err := newOutboundRealmPacketCarrier(sender, receiver.LocalAddr())
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			done := make(chan struct{})
			go func() {
				defer close(done)
				session, err := httpclient.DialRuntimeQUIC(ctx, carrier, &tls.Config{ServerName: "localhost", NextProtos: []string{"h3"}}, nil, spec.codec(), nil)
				if err == nil {
					_ = session.Close()
				}
			}()
			defer func() { cancel(); <-done }()
			deadline, _ := ctx.Deadline()
			if err := receiver.SetReadDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			decoder := spec.codec()
			encoded := make([]byte, 65536)
			for {
				n, source, err := receiver.ReadFromUDP(encoded)
				if err != nil {
					t.Fatal("no obfuscated QUIC Initial reached the selected peer", err)
				}
				packet, ok := decoder.Decode(encoded[:n], source)
				if ok && len(packet) >= 5 && packet[0]&0xc0 == 0xc0 && source.String() == sender.LocalAddr().String() {
					break
				}
			}
		})
	}
}
