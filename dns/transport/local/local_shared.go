package local

import (
	"context"
	"errors"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/dns/transport/lifecycle"
	"github.com/sagernet/sing-box/dns/transport/local/systemconfig"
	E "github.com/sagernet/sing/common/exceptions"

	mDNS "github.com/miekg/dns"
)

type localServerSet struct {
	config      *systemconfig.Config
	transports  []adapter.DNSTransport
	serverScope *adapter.Scope
}

func (t *Transport) serverSetFor(systemConfig *systemconfig.Config) (*localServerSet, error) {
	serverSet := t.serverSet.Load()
	if serverSet != nil && serverSet.config == systemConfig {
		return serverSet, nil
	}
	t.serverSetAccess.Lock()
	defer t.serverSetAccess.Unlock()
	serverSet = t.serverSet.Load()
	if serverSet != nil && serverSet.config == systemConfig {
		return serverSet, nil
	}
	serverScope, err := t.serverScopes.New(t.ctx, t.logger)
	if err != nil {
		if errors.Is(err, lifecycle.ErrSocketCohortBusy) && serverSet != nil {
			t.requestServerRefresh()
			return serverSet, nil
		}
		return nil, err
	}
	transports := make([]adapter.DNSTransport, 0, len(systemConfig.Servers))
	for _, serverAddr := range systemConfig.Servers {
		var serverTransport adapter.DNSTransport
		if systemConfig.UseTCP {
			serverTransport = transport.NewTCPRaw(dns.NewTransportAdapter(C.DNSTypeTCP, "", nil), t.dialer, serverAddr)
		} else {
			serverTransport = transport.NewUDPRaw(t.logger, dns.NewTransportAdapter(C.DNSTypeUDP, "", nil), t.dialer, serverAddr)
		}
		err := serverTransport.Start(adapter.StartStateStart, serverScope)
		if err != nil {
			t.serverScopes.Retire(serverScope)
			return nil, E.Cause(err, "initialize transport for ", serverAddr)
		}
		transports = append(transports, serverTransport)
	}
	newServerSet := &localServerSet{
		config:      systemConfig,
		transports:  transports,
		serverScope: serverScope,
	}
	oldServerSet := t.swapServerSet(newServerSet)
	if t.producersStopped.Load() {
		for _, server := range newServerSet.transports {
			if producer, ok := server.(interface{ StopRuntimeProducers() }); ok {
				producer.StopRuntimeProducers()
			}
		}
	}
	if oldServerSet != nil {
		t.serverScopes.Retire(oldServerSet.serverScope)
	}
	return newServerSet, nil
}

// searchName returns the name to build the search list from. A question name
// is always rooted, so whether the caller wrote the trailing dot is not known
// here. Only a single label is treated as unrooted: any other name is queried
// as is, which keeps it from being sent with a search domain appended.
func searchName(fqdn string) string {
	name := dns.FqdnToDomain(fqdn)
	if name == "" || strings.Contains(name, ".") {
		return fqdn
	}
	return name
}

// loadConfiguration is replaced by tests.
var loadConfiguration = (*systemconfig.Source).Configuration

func (t *Transport) exchangeAsync(ctx context.Context, message *mDNS.Msg, systemConfig *systemconfig.Config, domain string, callback func(response *mDNS.Msg, err error)) {
	if err := transport.ValidateQuestionName(message.Question[0].Name); err != nil {
		callback(nil, err)
		return
	}
	serverSet, err := t.serverSetFor(systemConfig)
	if err != nil {
		callback(nil, err)
		return
	}
	// Backpressure may retain the current set; keep its resolver options and
	// search list consistent with its actual sockets.
	systemConfig = serverSet.config
	names := systemConfig.NameList(domain)
	if len(names) == 0 {
		callback(nil, E.New("invalid domain: ", domain))
		return
	}
	transport.ExchangeNames(ctx, names, message.Question[0], func(fqdn string) transport.AsyncExchanger {
		return newNameExchanger(systemConfig, serverSet, message, fqdn)
	}, callback)
}

func newNameExchanger(systemConfig *systemconfig.Config, serverSet *localServerSet, message *mDNS.Msg, fqdn string) transport.AsyncExchanger {
	serverOffset := systemConfig.ServerOffset()
	serverCount := uint32(len(serverSet.transports))
	attemptExchangers := make([]transport.AsyncExchanger, 0, systemConfig.Attempts*int(serverCount))
	for range systemConfig.Attempts {
		for j := range serverCount {
			serverTransport := serverSet.transports[(serverOffset+j)%serverCount]
			attemptExchangers = append(attemptExchangers, func(exchangeCtx context.Context, exchangeCallback func(response *mDNS.Msg, err error)) {
				attemptCtx, cancel := context.WithTimeout(exchangeCtx, systemConfig.Timeout)
				serverTransport.ExchangeAsync(attemptCtx, transport.NewFanOutRequest(message, fqdn, systemConfig.TrustAD), func(response *mDNS.Msg, attemptErr error) {
					cancel()
					exchangeCallback(response, attemptErr)
				})
			})
		}
	}
	return func(ctx context.Context, callback func(*mDNS.Msg, error)) {
		transport.ExchangeSequential(ctx, attemptExchangers, nil, func(response *mDNS.Msg, err error) {
			if err != nil {
				err = E.Cause(err, fqdn)
			}
			callback(response, err)
		})
	}
}

func (t *Transport) requestServerRefresh() {
	t.refresh.Request(&t.producers, t.producerCtx, 0, t.serverScopes.WaitReady, func(ctx context.Context) bool {
		if ctx.Err() != nil {
			return false
		}
		_, err := t.serverSetFor(loadConfiguration(t.configSource))
		return errors.Is(err, lifecycle.ErrSocketCohortBusy)
	})
}
