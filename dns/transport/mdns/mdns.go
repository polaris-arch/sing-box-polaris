package mdns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport/lifecycle"
	"github.com/sagernet/sing-box/dns/transport/local/systemconfig"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

const (
	mdnsPort        = 5353
	mdnsClassTopBit = 1 << 15
	mdnsTimeout     = time.Second
)

var (
	mdnsGroupIPv4  = net.IPv4(224, 0, 0, 251)
	mdnsGroupIPv6  = net.ParseIP("ff02::fb")
	mdnsLocalZones = []string{
		"local.",
		"254.169.in-addr.arpa.",
		"8.e.f.ip6.arpa.",
		"9.e.f.ip6.arpa.",
		"a.e.f.ip6.arpa.",
		"b.e.f.ip6.arpa.",
	}
)

func IsLocalDomain(name string) bool {
	canonical := mDNS.CanonicalName(name)
	return common.Any(mdnsLocalZones, func(zone string) bool {
		return canonical == zone || strings.HasSuffix(canonical, "."+zone)
	})
}

func RegisterTransport(registry *dns.TransportRegistry) {
	dns.RegisterTransport[option.MDNSDNSServerOptions](registry, C.DNSTypeMDNS, NewTransport)
}

var (
	_ adapter.DNSTransport                    = (*Transport)(nil)
	_ adapter.DNSTransportWithPreferredDomain = (*Transport)(nil)
	_ adapter.DNSTransportWithEnvironment     = (*Transport)(nil)
)

type Transport struct {
	socketErrors      packetSocketErrors
	work              lifecycle.Work
	runtimeResource   adapter.RuntimeResourceSource
	operationCtx      context.Context
	operationCancel   context.CancelFunc
	constructionOwned bool
	startOnce         sync.Once
	startErr          error
	closeOnce         sync.Once
	closeErr          error
	dns.TransportAdapter
	ctx            context.Context
	logger         logger.ContextLogger
	networkManager adapter.NetworkManager
	interfaceNames badoption.Listable[string]
	configSource   *systemconfig.Source
}

// closeConfigSource is replaced by tests.
var closeConfigSource = (*systemconfig.Source).Close

func NewTransport(ctx context.Context, logger log.ContextLogger, tag string, options option.MDNSDNSServerOptions) (adapter.DNSTransport, error) {
	configSource := systemconfig.NewSource(ctx)
	resource, _ := adapter.RuntimeResourceSourceFromContext(ctx)
	operationCtx, operationCancel := context.WithCancel(ctx)
	t := &Transport{
		runtimeResource: resource, operationCtx: operationCtx, operationCancel: operationCancel,
		TransportAdapter: dns.NewTransportAdapterWithLocalOptions(C.DNSTypeMDNS, tag, options.LocalDNSServerOptions),
		ctx:              ctx,
		logger:           logger,
		networkManager:   service.FromContext[adapter.NetworkManager](ctx),
		interfaceNames:   options.Interface,
		configSource:     configSource,
	}
	var err error
	t.constructionOwned, err = lifecycle.ConstructionCleanup(ctx, t.close)
	if err != nil {
		return nil, err
	}
	return t, nil
}

func NewRawTransport(transportAdapter dns.TransportAdapter, ctx context.Context, logger log.ContextLogger) *Transport {
	resource, _ := adapter.RuntimeResourceSourceFromContext(ctx)
	operationCtx, operationCancel := context.WithCancel(ctx)
	return &Transport{
		runtimeResource: resource, operationCtx: operationCtx, operationCancel: operationCancel,
		TransportAdapter: transportAdapter,
		ctx:              ctx,
		logger:           logger,
		networkManager:   service.FromContext[adapter.NetworkManager](ctx),
	}
}

func (t *Transport) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	t.startOnce.Do(func() {
		if !t.constructionOwned {
			_, t.startErr = lifecycle.ConstructionCleanup(adapter.ContextWithConstructionScope(context.Background(), scope), t.close)
		}
	})
	if t.startErr != nil {
		return t.startErr
	}
	done, ok := t.work.Reserve()
	if !ok {
		return lifecycle.ErrStopped
	}
	defer done()
	if scope.Context().Err() != nil {
		return scope.Context().Err()
	}
	if t.work.Sealed() {
		return lifecycle.ErrStopped
	}
	return scope.Context().Err()
}

func (t *Transport) StopRuntimeProducers()  {}
func (t *Transport) StopRuntimeOperations() { t.work.Seal(); t.operationCancel() }
func (t *Transport) close() error {
	t.closeOnce.Do(func() {
		t.StopRuntimeOperations()
		t.work.Wait()
		if t.configSource != nil {
			t.closeErr = lifecycle.Uncertain("mDNS configuration source", closeConfigSource(t.configSource))
		}
		t.closeErr = E.Errors(t.closeErr, t.socketErrors.result())
	})
	return t.closeErr
}

func (t *Transport) Reset() {
	_, done, err := t.work.Operation(context.Background(), t.runtimeResource)
	if err != nil {
		return
	}
	defer done()
	if t.configSource != nil {
		t.configSource.Reset()
	}
}

func (t *Transport) PreferredDomain(domain string) bool {
	return IsLocalDomain(domain)
}

func (t *Transport) Environment() []string {
	_, done, err := t.work.Operation(context.Background(), t.runtimeResource)
	if err != nil {
		return nil
	}
	defer done()
	if t.configSource == nil {
		return nil
	}
	return t.configSource.Configuration().Signature()
}

func (t *Transport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	ctx, done, err := t.work.Operation(ctx, t.runtimeResource)
	if err != nil {
		return nil, err
	}
	defer done()
	return t.exchange(ctx, message)
}

func (t *Transport) exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	ctx, unlink := lifecycle.LinkCancellation(ctx, t.operationCtx)
	defer unlink()
	targets, err := t.queryTargets()
	if err != nil {
		return nil, E.Cause(err, "mdns: prepare interfaces")
	}
	request := makeQueryMessage(message)
	rawMessage, err := request.Pack()
	if err != nil {
		return nil, E.Cause(err, "mdns: pack request")
	}
	exchangeCtx, cancel := context.WithTimeout(ctx, mdnsTimeout)
	defer cancel()
	results := make(chan exchangeResult, len(targets))
	var group sync.WaitGroup
	for _, target := range targets {
		group.Add(1)
		go func(target queryTarget) {
			defer group.Done()
			response, err := t.exchangeTarget(exchangeCtx, target, rawMessage, message.Question[0])
			if err != nil || response != nil {
				results <- exchangeResult{response: response, err: err}
			}
		}(target)
	}
	// A cancelled context is a request to close the sockets. Every actual socket
	// reader and close callback is joined before the operation reservation ends.
	group.Wait()
	close(results)
	response := newResponse(message)
	seenRecords := make(map[string]bool)
	var (
		exchangeErr      error
		completedTargets int
	)
	for result := range results {
		if result.err != nil {
			exchangeErr = E.Errors(exchangeErr, result.err)
			t.logger.TraceContext(ctx, result.err)
			continue
		}
		completedTargets++
		mergeResponse(response, result.response, seenRecords)
	}
	if len(response.Answer) > 0 || len(response.Ns) > 0 || len(response.Extra) > 0 {
		return response, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if completedTargets == 0 && exchangeErr != nil {
		return nil, exchangeErr
	}
	return response, nil
}

func (t *Transport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {
	ctx, done, err := t.work.Operation(ctx, t.runtimeResource)
	if err != nil {
		callback(nil, err)
		return
	}
	go func() { defer done(); callback(t.exchange(ctx, message)) }()
}

type exchangeResult struct {
	response *mDNS.Msg
	err      error
}

type queryTarget struct {
	iface  control.Interface
	family string
}

// listenTargetPacket is replaced by completion-barrier tests.
var listenTargetPacket = (*Transport).listenPacket

func (t *Transport) exchangeTarget(ctx context.Context, target queryTarget, rawMessage []byte, question mDNS.Question) (*mDNS.Msg, error) {
	packetConn, destination, err := listenTargetPacket(t, ctx, target)
	if err != nil {
		return nil, err
	}
	packetConn = &ownedPacketConn{PacketConn: packetConn, errors: &t.socketErrors}
	defer packetConn.Close()
	closeDone := make(chan struct{})
	stopClose := context.AfterFunc(ctx, func() { defer close(closeDone); _ = packetConn.Close() })
	defer func() {
		if !stopClose() {
			<-closeDone
		}
	}()

	_, err = packetConn.WriteTo(rawMessage, destination)
	if err != nil {
		return nil, E.Cause(err, "mdns: write request on ", target.iface.Name, " ", target.family)
	}
	if deadline, ok := ctx.Deadline(); ok {
		if err = packetConn.SetReadDeadline(deadline); err != nil {
			return nil, E.Cause(err, "mdns: set deadline on ", target.iface.Name, " ", target.family)
		}
	}
	response := newResponseFromQuestion(question)
	seenRecords := make(map[string]bool)
	buffer := buf.Get(buf.UDPBufferSize)
	defer buf.Put(buffer)
	for {
		n, source, readErr := packetConn.ReadFrom(buffer)
		if readErr != nil {
			if E.IsTimeout(readErr) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return response, nil
			}
			return nil, E.Cause(readErr, "mdns: read response on ", target.iface.Name, " ", target.family)
		}
		if !validSource(source, target) {
			continue
		}
		var candidate mDNS.Msg
		err = candidate.Unpack(buffer[:n])
		if err != nil {
			t.logger.TraceContext(ctx, "mdns: unpack response: ", err)
			continue
		}
		if !validResponse(&candidate, question) {
			continue
		}
		normalizeResponse(&candidate, question)
		mergeResponse(response, &candidate, seenRecords)
	}
}

func (t *Transport) listenPacket(ctx context.Context, target queryTarget) (net.PacketConn, net.Addr, error) {
	var listenConfig net.ListenConfig
	listenConfig.Control = control.Append(listenConfig.Control, control.BindToInterface(t.networkManager.InterfaceFinder(), target.iface.Name, target.iface.Index))
	netInterface := target.iface.NetInterface()
	switch target.family {
	case "udp4":
		packetConn, err := listenConfig.ListenPacket(ctx, "udp4", "0.0.0.0:0")
		if err != nil {
			return nil, nil, E.Cause(err, "mdns: listen on ", target.iface.Name, " udp4")
		}
		ipv4Conn := ipv4.NewPacketConn(packetConn)
		err = ipv4Conn.SetMulticastInterface(&netInterface)
		if err != nil {
			t.closeSetupPacket(packetConn)
			return nil, nil, E.Cause(err, "mdns: set multicast interface on ", target.iface.Name, " udp4")
		}
		_ = ipv4Conn.SetMulticastTTL(255)
		return packetConn, &net.UDPAddr{IP: mdnsGroupIPv4, Port: mdnsPort}, nil
	case "udp6":
		packetConn, err := listenConfig.ListenPacket(ctx, "udp6", "[::]:0")
		if err != nil {
			return nil, nil, E.Cause(err, "mdns: listen on ", target.iface.Name, " udp6")
		}
		ipv6Conn := ipv6.NewPacketConn(packetConn)
		err = ipv6Conn.SetMulticastInterface(&netInterface)
		if err != nil {
			t.closeSetupPacket(packetConn)
			return nil, nil, E.Cause(err, "mdns: set multicast interface on ", target.iface.Name, " udp6")
		}
		_ = ipv6Conn.SetMulticastHopLimit(255)
		return packetConn, &net.UDPAddr{IP: mdnsGroupIPv6, Port: mdnsPort, Zone: target.iface.Name}, nil
	default:
		return nil, nil, E.New("mdns: unknown network: ", target.family)
	}
}

func (t *Transport) queryTargets() ([]queryTarget, error) {
	interfaces, err := t.fetchInterfaces()
	if err != nil {
		return nil, err
	}
	var targets []queryTarget
	for _, iface := range interfaces {
		supports4, supports6 := interfaceFamilies(iface)
		if supports4 {
			targets = append(targets, queryTarget{
				iface:  iface,
				family: "udp4",
			})
		}
		if supports6 {
			targets = append(targets, queryTarget{
				iface:  iface,
				family: "udp6",
			})
		}
	}
	if len(targets) == 0 {
		return nil, E.New("missing usable mDNS interfaces")
	}
	return targets, nil
}

func (t *Transport) fetchInterfaces() ([]control.Interface, error) {
	finder := t.networkManager.InterfaceFinder()
	var interfaces []control.Interface
	if len(t.interfaceNames) > 0 {
		for _, interfaceName := range t.interfaceNames {
			iface, err := finder.ByName(interfaceName)
			if err != nil {
				t.logger.Warn("mdns: interface ", interfaceName, " not found")
				continue
			}
			if !isUsableInterface(*iface) {
				t.logger.Warn("mdns: interface ", interfaceName, " is not usable")
				continue
			}
			interfaces = append(interfaces, *iface)
		}
	} else {
		var myInterfaces []string
		interfaceMonitor := t.networkManager.InterfaceMonitor()
		if interfaceMonitor != nil {
			myInterfaces = interfaceMonitor.MyInterfaces()
		}
		interfaces = common.Filter(finder.Interfaces(), func(iface control.Interface) bool {
			return isUsableInterface(iface) && iface.Flags&net.FlagPointToPoint == 0 && !slices.Contains(myInterfaces, iface.Name)
		})
	}
	if len(interfaces) == 0 {
		return nil, E.New("mdns: missing usable interface")
	}
	return interfaces, nil
}

func isUsableInterface(iface control.Interface) bool {
	return iface.Flags&net.FlagUp != 0 &&
		iface.Flags&net.FlagMulticast != 0 &&
		iface.Flags&net.FlagLoopback == 0
}

func interfaceFamilies(iface control.Interface) (supports4, supports6 bool) {
	for _, prefix := range iface.Addresses {
		addr := prefix.Addr()
		if addr.IsLoopback() {
			continue
		}
		if addr.Is4() {
			supports4 = true
		} else if addr.Is6() && !addr.Is4In6() {
			supports6 = true
		}
		if supports4 && supports6 {
			return
		}
	}
	return
}

func makeQueryMessage(message *mDNS.Msg) *mDNS.Msg {
	request := &mDNS.Msg{
		Question: slices.Clone(message.Question),
	}
	for i := range request.Question {
		stripQuestionClass(&request.Question[i])
	}
	return request
}

func newResponse(message *mDNS.Msg) *mDNS.Msg {
	response := newResponseFromQuestion(message.Question[0])
	response.Id = message.Id
	return response
}

func newResponseFromQuestion(question mDNS.Question) *mDNS.Msg {
	stripQuestionClass(&question)
	return &mDNS.Msg{
		Response:      true,
		Authoritative: true,
		Rcode:         mDNS.RcodeSuccess,
		Question:      []mDNS.Question{question},
	}
}

func validSource(source net.Addr, target queryTarget) bool {
	sourceUDP, isUDP := source.(*net.UDPAddr)
	if !isUDP || sourceUDP.Port != mdnsPort {
		return false
	}
	sourceAddr, loaded := netip.AddrFromSlice(sourceUDP.IP)
	if !loaded {
		return false
	}
	sourceAddr = sourceAddr.Unmap()
	if (target.family == "udp4" && !sourceAddr.Is4()) || (target.family == "udp6" && !sourceAddr.Is6()) {
		return false
	}
	for _, prefix := range target.iface.Addresses {
		if prefix.Contains(sourceAddr) {
			return true
		}
	}
	return false
}

func validResponse(response *mDNS.Msg, question mDNS.Question) bool {
	if !response.Response ||
		response.Opcode != mDNS.OpcodeQuery ||
		response.Rcode != mDNS.RcodeSuccess {
		return false
	}
	for _, responseQuestion := range response.Question {
		if questionMatches(responseQuestion, question) {
			return true
		}
	}
	return responseHasMatchingRecord(response, question)
}

func responseHasMatchingRecord(response *mDNS.Msg, question mDNS.Question) bool {
	for _, recordList := range [][]mDNS.RR{response.Answer, response.Ns, response.Extra} {
		for _, record := range recordList {
			if recordMatchesQuestion(record, question) {
				return true
			}
		}
	}
	return false
}

func questionMatches(left mDNS.Question, right mDNS.Question) bool {
	stripQuestionClass(&left)
	stripQuestionClass(&right)
	return left.Qtype == right.Qtype &&
		left.Qclass == right.Qclass &&
		strings.EqualFold(left.Name, right.Name)
}

func recordMatchesQuestion(record mDNS.RR, question mDNS.Question) bool {
	header := record.Header()
	return strings.EqualFold(header.Name, question.Name) &&
		(question.Qtype == mDNS.TypeANY ||
			header.Rrtype == question.Qtype ||
			header.Rrtype == mDNS.TypeCNAME)
}

func normalizeResponse(response *mDNS.Msg, question mDNS.Question) {
	response.Id = 0
	response.Question = []mDNS.Question{question}
	for i := range response.Question {
		stripQuestionClass(&response.Question[i])
	}
	for _, recordList := range [][]mDNS.RR{response.Answer, response.Ns, response.Extra} {
		for _, record := range recordList {
			stripRecordClass(record)
		}
	}
}

func mergeResponse(destination *mDNS.Msg, source *mDNS.Msg, seenRecords map[string]bool) {
	appendRecords := func(destinationRecords *[]mDNS.RR, sourceRecords []mDNS.RR) {
		for _, record := range sourceRecords {
			key := record.String()
			if seenRecords[key] {
				continue
			}
			seenRecords[key] = true
			*destinationRecords = append(*destinationRecords, record)
		}
	}
	appendRecords(&destination.Answer, source.Answer)
	appendRecords(&destination.Ns, source.Ns)
	appendRecords(&destination.Extra, source.Extra)
}

func stripQuestionClass(question *mDNS.Question) {
	question.Qclass &^= mdnsClassTopBit
}

func stripRecordClass(record mDNS.RR) {
	record.Header().Class &^= mdnsClassTopBit
}
