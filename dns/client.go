package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"hash/fnv"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/compatible"
	"github.com/sagernet/sing-box/common/interrupt"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/internal/runtimegraph"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/contrab/freelru"
	"github.com/sagernet/sing/contrab/maphash"
	"github.com/sagernet/sing/service"

	"github.com/miekg/dns"
)

var (
	ErrNoRawSupport           = E.New("no raw query support by current transport")
	ErrNotCached              = E.New("not cached")
	ErrResponseRejected       = E.New("response rejected")
	ErrResponseRejectedCached = E.Extend(ErrResponseRejected, "cached")
)

var _ adapter.DNSClient = (*Client)(nil)

type Client struct {
	ctx               context.Context
	refreshOwner      *runtimegraph.DNSRefreshOwner
	runtimeResource   adapter.RuntimeResourceSource
	timeout           time.Duration
	disableCache      bool
	disableExpire     bool
	optimisticTimeout time.Duration
	cacheCapacity     uint32
	clientSubnet      netip.Prefix
	rdrc              adapter.RDRCStore
	initRDRCFunc      func() adapter.RDRCStore
	dnsCache          adapter.DNSCacheStore
	initDNSCacheFunc  func() adapter.DNSCacheStore
	networkManager    adapter.NetworkManager
	logger            logger.ContextLogger
	cache             *freelru.Cache[dnsCacheKey, *dns.Msg]
	cacheLock         compatible.Map[dnsExchangeKey, chan struct{}]
	backgroundRefresh compatible.Map[dnsCacheKey, struct{}]
}

type ClientOptions struct {
	Context           context.Context
	Timeout           time.Duration
	DisableCache      bool
	DisableExpire     bool
	OptimisticTimeout time.Duration
	CacheCapacity     uint32
	ClientSubnet      netip.Prefix
	RDRC              func() adapter.RDRCStore
	DNSCache          func() adapter.DNSCacheStore
	Logger            logger.ContextLogger
}

const MinCacheCapacity = 1024

func NewClient(options ClientOptions) *Client {
	cacheCapacity := max(options.CacheCapacity, MinCacheCapacity)
	runtimeResource, _ := adapter.RuntimeResourceSourceFromContext(options.Context)
	client := &Client{
		ctx:               options.Context,
		runtimeResource:   runtimeResource,
		refreshOwner:      runtimegraph.NewDNSRefreshOwner(options.Context),
		timeout:           options.Timeout,
		disableCache:      options.DisableCache,
		disableExpire:     options.DisableExpire,
		optimisticTimeout: options.OptimisticTimeout,
		cacheCapacity:     cacheCapacity,
		clientSubnet:      options.ClientSubnet,
		initRDRCFunc:      options.RDRC,
		initDNSCacheFunc:  options.DNSCache,
		logger:            options.Logger,
	}
	if client.timeout == 0 {
		client.timeout = C.DNSTimeout
	}
	if !client.disableCache && client.initDNSCacheFunc == nil {
		client.initializeMemoryCache()
	}
	return client
}

type dnsCacheKey struct {
	dns.Question
	transportTag string
	clientSubnet netip.Prefix
	environment  uint64
	hintFamily   uint8
}

type dnsExchangeKey struct {
	dnsCacheKey
	timeout time.Duration
}

func (k dnsCacheKey) persistentName() string {
	name := k.transportTag
	if k.clientSubnet.IsValid() {
		name += "\x00" + k.clientSubnet.String()
	}
	if k.environment != 0 {
		name += "\x01" + strconv.FormatUint(k.environment, 36)
	}
	if k.hintFamily != 0 {
		name += "\x02" + strconv.Itoa(int(k.hintFamily))
	}
	return name
}

func (c *Client) newCacheKey(transport adapter.DNSTransport, question dns.Question, message *dns.Msg, options adapter.DNSQueryOptions) dnsCacheKey {
	var clientSubnet netip.Prefix
	if !options.RemoveClientSubnet {
		clientSubnet = options.ClientSubnet
		if !clientSubnet.IsValid() {
			clientSubnet = c.clientSubnet
		}
		if !clientSubnet.IsValid() {
			clientSubnet = clientSubnetFromMessage(message)
		}
	}
	// A cached HTTPS/SVCB answer has already had its address hints filtered.
	// Sharing it across route changes could expose or hide an address family.
	var hintFamily uint8
	if question.Qtype == dns.TypeHTTPS || question.Qtype == dns.TypeSVCB {
		switch options.Strategy {
		case C.DomainStrategyIPv4Only:
			hintFamily = 4
		case C.DomainStrategyIPv6Only:
			hintFamily = 6
		}
	}
	return dnsCacheKey{
		Question:     question,
		hintFamily:   hintFamily,
		transportTag: transport.Tag(),
		clientSubnet: clientSubnet,
		environment:  c.environmentHash(transport),
	}
}

func (c *Client) finishCacheKey(transport adapter.DNSTransport, key dnsCacheKey) (dnsCacheKey, bool) {
	environment := c.environmentHash(transport)
	if environment == key.environment || key.environment == 0 {
		key.environment = environment
		return key, true
	}
	return key, false
}

func (c *Client) environmentHash(transport adapter.DNSTransport) uint64 {
	environmentTransport, withEnvironment := transport.(adapter.DNSTransportWithEnvironment)
	if !withEnvironment {
		return 0
	}
	var networkEnvironment uint64
	if c.networkManager != nil {
		networkEnvironment = c.networkManager.NetworkEnvironment()
	}
	environment := environmentTransport.Environment()
	if len(environment) == 0 {
		return networkEnvironment
	}
	digest := fnv.New64a()
	for _, entry := range environment {
		digest.Write([]byte(entry))
		digest.Write([]byte{0})
	}
	var hashBytes [8]byte
	binary.BigEndian.PutUint64(hashBytes[:], networkEnvironment)
	digest.Write(hashBytes[:])
	return digest.Sum64()
}

func (c *Client) Start() {
	c.networkManager = service.FromContext[adapter.NetworkManager](c.ctx)
	if c.initRDRCFunc != nil {
		c.rdrc = c.initRDRCFunc()
	}
	if c.initDNSCacheFunc != nil {
		c.dnsCache = c.initDNSCacheFunc()
	}
	if c.dnsCache == nil {
		c.initializeMemoryCache()
	}
}

func (c *Client) initializeMemoryCache() {
	if c.disableCache || c.cache != nil {
		return
	}
	c.cache = common.Must1(freelru.New[dnsCacheKey, *dns.Msg](c.cacheCapacity, maphash.NewHasher[dnsCacheKey]().Hash32, true))
}

func extractNegativeTTL(response *dns.Msg) (uint32, bool) {
	for _, record := range response.Ns {
		if soa, isSOA := record.(*dns.SOA); isSOA {
			soaTTL := soa.Header().Ttl
			soaMinimum := soa.Minttl
			if soaTTL < soaMinimum {
				return soaTTL, true
			}
			return soaMinimum, true
		}
	}
	return 0, false
}

func computeTimeToLive(response *dns.Msg) uint32 {
	var timeToLive uint32
	if len(response.Answer) == 0 {
		if soaTTL, hasSOA := extractNegativeTTL(response); hasSOA {
			return soaTTL
		}
	}
	for _, recordList := range [][]dns.RR{response.Answer, response.Ns, response.Extra} {
		for _, record := range recordList {
			if record.Header().Rrtype == dns.TypeOPT {
				continue
			}
			if timeToLive == 0 || record.Header().Ttl > 0 && record.Header().Ttl < timeToLive {
				timeToLive = record.Header().Ttl
			}
		}
	}
	return timeToLive
}

func normalizeTTL(response *dns.Msg, timeToLive uint32) {
	for _, recordList := range [][]dns.RR{response.Answer, response.Ns, response.Extra} {
		for _, record := range recordList {
			if record.Header().Rrtype == dns.TypeOPT {
				continue
			}
			record.Header().Ttl = timeToLive
		}
	}
}

type exchangeStatus int

const (
	exchangeReady exchangeStatus = iota
	exchangeDone
	exchangeWait
)

type exchangeOperation struct {
	ctx             context.Context
	message         *dns.Msg
	question        dns.Question
	messageId       uint16
	options         adapter.DNSQueryOptions
	responseChecker func(response *dns.Msg) bool
	disableCache    bool
	cacheKey        dnsCacheKey
	releaseCond     func()
}

func (o *exchangeOperation) release() {
	if o.releaseCond != nil {
		o.releaseCond()
		o.releaseCond = nil
	}
}

func (c *Client) beginExchange(ctx context.Context, transport adapter.DNSTransport, message *dns.Msg, options adapter.DNSQueryOptions, responseChecker func(response *dns.Msg) bool, allowWait bool) (*exchangeOperation, *dns.Msg, exchangeStatus, error) {
	err := ctx.Err()
	if err != nil {
		return nil, nil, exchangeDone, err
	}
	if len(message.Question) == 0 {
		if c.logger != nil {
			c.logger.WarnContext(ctx, "bad question size: ", len(message.Question))
		}
		return nil, FixedResponseStatus(message, dns.RcodeFormatError), exchangeDone, nil
	}
	question := message.Question[0]
	if question.Qtype == dns.TypeA && options.Strategy == C.DomainStrategyIPv6Only || question.Qtype == dns.TypeAAAA && options.Strategy == C.DomainStrategyIPv4Only {
		if c.logger != nil {
			c.logger.DebugContext(ctx, "strategy rejected")
		}
		return nil, FixedResponseStatus(message, dns.RcodeSuccess), exchangeDone, nil
	}
	isSimpleRequest := len(message.Question) == 1 &&
		len(message.Ns) == 0 &&
		(len(message.Extra) == 0 || len(message.Extra) == 1 &&
			message.Extra[0].Header().Rrtype == dns.TypeOPT &&
			message.Extra[0].Header().Class > 0 &&
			message.Extra[0].Header().Ttl == 0 &&
			common.All(message.Extra[0].(*dns.OPT).Option, func(it dns.EDNS0) bool {
				return it.Option() == dns.EDNS0SUBNET
			}))
	message = c.prepareExchangeMessage(message, options)
	disableCache := !isSimpleRequest || c.disableCache || options.DisableCache
	operation := &exchangeOperation{
		message:         message,
		question:        question,
		messageId:       message.Id,
		options:         options,
		responseChecker: responseChecker,
		disableCache:    disableCache,
	}
	if !disableCache {
		cacheKey := c.newCacheKey(transport, question, message, options)
		operation.cacheKey = cacheKey
		exchangeKey := dnsExchangeKey{dnsCacheKey: cacheKey, timeout: options.Timeout}
		cond, loaded := c.cacheLock.LoadOrStore(exchangeKey, make(chan struct{}))
		if !loaded {
			operation.releaseCond = func() {
				c.cacheLock.Delete(exchangeKey)
				close(cond)
			}
		}
		for {
			response, ttl, isStale := c.loadResponse(cacheKey)
			if response != nil && (!isStale || !options.DisableOptimisticCache) {
				operation.release()
				if isStale {
					c.backgroundRefreshDNS(ctx, transport, cacheKey, message.Copy(), options)
				}
				if responseChecker != nil && !responseChecker(response) {
					logRejectedResponse(c.logger, ctx, response)
					return nil, nil, exchangeDone, ErrResponseRejectedCached
				}
				if isStale {
					logOptimisticResponse(c.logger, ctx, response)
				} else {
					logCachedResponse(c.logger, ctx, response, ttl)
				}
				response.Id = message.Id
				return nil, response, exchangeDone, nil
			}
			if !loaded {
				break
			}
			if !allowWait {
				return nil, nil, exchangeWait, nil
			}
			select {
			case <-cond:
			case <-ctx.Done():
				return nil, nil, exchangeDone, ctx.Err()
			}
			err = ctx.Err()
			if err != nil {
				return nil, nil, exchangeDone, err
			}
			cacheKey = c.newCacheKey(transport, question, message, options)
			operation.cacheKey = cacheKey
			loaded = false
		}
	}

	contextTransport, transportTagLoaded := adapter.DNSTransportTagFromContext(ctx)
	if transportTagLoaded && transport.Tag() == contextTransport {
		operation.release()
		return nil, nil, exchangeDone, E.New("DNS query loopback in transport[", contextTransport, "]")
	}
	operation.ctx = adapter.ContextWithDNSTransportTag(interrupt.ContextWithIsExternalConnection(ctx, false), transport.Tag())
	if !disableCache && responseChecker != nil && c.rdrc != nil {
		rejected := c.rdrc.LoadRDRC(transport.Tag(), question.Name, question.Qtype)
		if rejected {
			operation.release()
			return nil, nil, exchangeDone, ErrResponseRejectedCached
		}
	}
	return operation, nil, exchangeReady, nil
}

func (c *Client) finishExchange(transport adapter.DNSTransport, operation *exchangeOperation, response *dns.Msg) (*dns.Msg, error) {
	ctx := operation.ctx
	_, policy := transport.(*dnsPolicyTransport)
	if policy {
		if budget := dnsPolicyBudgetFrom(ctx); budget != nil && budget.parent.Err() != nil {
			return nil, budget.parent.Err()
		}
	}
	checkAdmission := func() error {
		if policy {
			// A deferred answer may have completed before its policy cutoff.
			if budget := dnsPolicyBudgetFrom(ctx); budget != nil {
				return budget.parent.Err()
			}
			return nil
		}
		return dnsPolicyCompletionError(ctx, time.Now())
	}
	question := operation.question
	disableCache := operation.disableCache || (response.Rcode != dns.RcodeSuccess && response.Rcode != dns.RcodeNameError)
	var rejected bool
	if operation.responseChecker != nil {
		if response.Rcode != dns.RcodeSuccess && response.Rcode != dns.RcodeNameError {
			rejected = true
		} else {
			rejected = !operation.responseChecker(response)
		}
	}
	if rejected {
		if err := checkAdmission(); err != nil {
			return nil, err
		}
		if !disableCache && c.rdrc != nil {
			c.rdrc.SaveRDRCAsync(transport.Tag(), question.Name, question.Qtype, c.logger)
		}
		logRejectedResponse(c.logger, ctx, response)
		return response, ErrResponseRejected
	}
	timeToLive := applyResponseOptions(question, response, operation.options)
	cacheKey, storable := operation.cacheKey, false
	if !disableCache {
		cacheKey, storable = c.finishCacheKey(transport, operation.cacheKey)
	}
	// Classifiers and cache-key/environment work must finish before admission.
	if err := checkAdmission(); err != nil {
		return nil, err
	}
	if storable {
		c.storeCache(cacheKey, response, timeToLive)
	}
	response.Id = operation.messageId
	requestEDNSOpt := operation.message.IsEdns0()
	responseEDNSOpt := response.IsEdns0()
	if responseEDNSOpt != nil && (requestEDNSOpt == nil || requestEDNSOpt.Version() < responseEDNSOpt.Version()) {
		response.Extra = common.Filter(response.Extra, func(it dns.RR) bool {
			return it.Header().Rrtype != dns.TypeOPT
		})
		if requestEDNSOpt != nil {
			response.SetEdns0(responseEDNSOpt.UDPSize(), responseEDNSOpt.Do())
		}
	}
	logExchangedResponse(c.logger, ctx, response, timeToLive)
	return response, nil
}

func (c *Client) Exchange(ctx context.Context, transport adapter.DNSTransport, message *dns.Msg, options adapter.DNSQueryOptions, responseChecker func(response *dns.Msg) bool) (answer *dns.Msg, resultErr error) {
	ownsAnswer := fakeIPClientOwnsAdmission(ctx) && transport.Type() == C.DNSTypeFakeIP
	ctx, releaseRuntime, runtimeErr := adapter.AcquireRuntimeOperation(ctx, c.runtimeResource)
	if runtimeErr != nil {
		return nil, runtimeErr
	}
	defer releaseRuntime()
	defer func() {
		if ownsAnswer && resultErr == nil && answer != nil {
			if err := protectFinalFakeIPAnswer(c.ctx, ctx, transport, answer); err != nil {
				answer = nil
				resultErr = err
			}
		}
	}()
	if options.Timeout == 0 {
		options.Timeout = c.timeout
	}
	if _, policy := transport.(*dnsPolicyTransport); !policy {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, options.Timeout)
		defer cancel()
	}
	operation, earlyResponse, status, err := c.beginExchange(ctx, transport, message, options, responseChecker, true)
	if status != exchangeReady {
		return earlyResponse, err
	}
	defer operation.release()
	response, err := c.exchangeToTransport(operation.ctx, transport, operation.message)
	if err != nil {
		if options.BootstrapFallback != nil && isDNSTransportFailure(err) {
			err = bootstrapTransportError{err}
		}
		return nil, err
	}
	return c.finishExchange(transport, operation, response)
}

func (c *Client) ExchangeAsync(ctx context.Context, transport adapter.DNSTransport, message *dns.Msg, options adapter.DNSQueryOptions, responseChecker func(response *dns.Msg) bool, callback func(response *dns.Msg, err error)) {
	if fakeIPClientOwnsAdmission(ctx) && transport.Type() == C.DNSTypeFakeIP {
		answerContext, deliverAnswer := ctx, callback
		callback = func(response *dns.Msg, err error) {
			if err == nil && response != nil {
				if protectionErr := protectFinalFakeIPAnswer(c.ctx, answerContext, transport, response); protectionErr != nil {
					response = nil
					err = protectionErr
				}
			}
			deliverAnswer(response, err)
		}
	}
	ctx, releaseCall, runtimeErr := adapter.AcquireRuntimeOperation(ctx, c.runtimeResource)
	if runtimeErr != nil {
		callback(nil, runtimeErr)
		return
	}
	defer releaseCall()
	ctx, releaseCallback, runtimeErr := adapter.AcquireRuntimeOperation(ctx, c.runtimeResource)
	if runtimeErr != nil {
		callback(nil, runtimeErr)
		return
	}
	originalCallback := callback
	callback = func(response *dns.Msg, err error) { defer releaseCallback(); originalCallback(response, err) }

	if owner := dnsRefreshLineage(ctx); owner != nil {
		operation, err := owner.Acquire()
		if err != nil {
			// The calling parent still owns this synchronous rejection callback.
			callback(nil, context.Canceled)
			return
		}
		go func() {
			defer operation.Release()
			response, err := c.Exchange(ctx, transport, message, options, responseChecker)
			callback(response, err)
		}()
		return
	}
	if options.Timeout == 0 {
		options.Timeout = c.timeout
	}
	ctx, cancel := context.WithTimeout(ctx, options.Timeout)
	operation, earlyResponse, status, err := c.beginExchange(ctx, transport, message, options, responseChecker, false)
	switch status {
	case exchangeDone:
		cancel()
		callback(earlyResponse, err)
		return
	case exchangeWait:
		go func() {
			response, exchangeErr := c.Exchange(ctx, transport, message, options, responseChecker)
			cancel()
			callback(response, exchangeErr)
		}()
		return
	}
	finish := func(response *dns.Msg, exchangeErr error) {
		cancel()
		if exchangeErr != nil {
			operation.release()
			callback(nil, exchangeErr)
			return
		}
		finishedResponse, finishErr := c.finishExchange(transport, operation, response)
		operation.release()
		callback(finishedResponse, finishErr)
	}
	c.exchangeToTransportAsync(operation.ctx, transport, operation.message, finish)
}

func (c *Client) Lookup(ctx context.Context, transport adapter.DNSTransport, domain string, options adapter.DNSQueryOptions, responseChecker func(response *dns.Msg) bool) ([]netip.Addr, error) {
	ctx, releaseRuntime, runtimeErr := adapter.AcquireRuntimeOperation(ctx, c.runtimeResource)
	if runtimeErr != nil {
		return nil, runtimeErr
	}
	defer releaseRuntime()
	if options.BootstrapFallback == nil {
		addresses, err, _ := c.lookupAddresses(ctx, transport, domain, options, responseChecker)
		return addresses, err
	}

	budget := options.Timeout
	if budget == 0 {
		budget = c.timeout
	}
	if deadline, ok := ctx.Deadline(); ok {
		budget = min(budget, time.Until(deadline))
	}
	// Leave time for the alternate lookup and the encrypted connection itself.
	options.Timeout = budget / 3
	if options.Timeout <= 0 {
		return nil, context.DeadlineExceeded
	}
	primaryCtx, cancel := context.WithTimeout(ctx, options.Timeout)
	addresses, primaryErr, transportFailed := c.lookupAddresses(primaryCtx, transport, domain, options, responseChecker)
	cancel()
	if !transportFailed {
		return addresses, primaryErr
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	fallback := options.BootstrapFallback
	options.BootstrapFallback = nil
	options.RemoveClientSubnet = true
	fallbackCtx, cancel := context.WithTimeout(ctx, options.Timeout)
	defer cancel()
	addresses, err, _ := c.lookupAddresses(fallbackCtx, fallback, domain, options, responseChecker)
	if err != nil {
		return nil, E.Errors(primaryErr, E.Cause(err, "bootstrap fallback"))
	}
	return addresses, nil
}

// HTTPStatusError preserves the resolver response code across both DoH transports.
type HTTPStatusError int

func (e HTTPStatusError) Error() string {
	return "unexpected status: " + strconv.Itoa(int(e)) + " " + http.StatusText(int(e))
}

type bootstrapTransportError struct{ error }

func (e bootstrapTransportError) Unwrap() error { return e.error }

func isDNSTransportFailure(err error) bool {
	if errors.Is(err, context.Canceled) || R.IsRejected(err) {
		return false
	}
	if status, ok := errors.AsType[HTTPStatusError](err); ok {
		return status == http.StatusTooManyRequests || status == http.StatusRequestTimeout || (status >= 500 && status < 600)
	}
	// An empty lookup error from Exchange means the transport could not
	// resolve its endpoint. A valid NODATA reply arrives without an error.
	if E.IsMulti(err, errDNSLookupEmpty, context.DeadlineExceeded, io.EOF, io.ErrUnexpectedEOF, io.ErrClosedPipe,
		syscall.ECONNREFUSED, syscall.ECONNRESET, syscall.ECONNABORTED, syscall.ENETDOWN,
		syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.ETIMEDOUT, syscall.EPIPE) {
		return true
	}
	networkErr, ok := errors.AsType[net.Error](err)
	return ok && networkErr.Timeout()
}

func (c *Client) lookupAddresses(ctx context.Context, transport adapter.DNSTransport, domain string, options adapter.DNSQueryOptions, responseChecker func(response *dns.Msg) bool) ([]netip.Addr, error, bool) {
	dnsName := dns.Fqdn(FqdnToDomain(domain))
	strategy := options.Strategy
	if options.LookupStrategy != C.DomainStrategyAsIS {
		strategy = options.LookupStrategy
		options.Strategy = strategy
	}
	var failed4, failed6 bool
	lookup := func(workerCtx context.Context, qType uint16) ([]netip.Addr, error) {
		addresses, err := c.lookupToExchange(workerCtx, transport, dnsName, qType, options, responseChecker)
		if options.BootstrapFallback != nil {
			_, failed := errors.AsType[bootstrapTransportError](err)
			failed = failed || errors.Is(err, RcodeError(dns.RcodeServerFailure))
			if qType == dns.TypeA {
				failed4 = failed
			} else {
				failed6 = failed
			}
		}
		return addresses, err
	}
	switch strategy {
	case C.DomainStrategyIPv4Only:
		addresses, err := lookup(ctx, dns.TypeA)
		return addresses, err, failed4
	case C.DomainStrategyIPv6Only:
		addresses, err := lookup(ctx, dns.TypeAAAA)
		return addresses, err, failed6
	}
	response4, response6, err := runRuntimeLookupPair(ctx, c.runtimeResource, lookup)
	if len(response4) == 0 && len(response6) == 0 {
		// A valid answer for either family, including NODATA, blocks fallback.
		return nil, err, failed4 && failed6
	}
	return sortAddresses(response4, response6, strategy), nil, false
}

func (c *Client) ClearCache() {
	if c.cache != nil {
		c.cache.Purge()
	}
	if c.dnsCache != nil {
		err := c.dnsCache.ClearDNSCache()
		if err != nil && c.logger != nil {
			c.logger.Warn("clear DNS cache: ", err)
		}
	}
}

func sortAddresses(response4 []netip.Addr, response6 []netip.Addr, strategy C.DomainStrategy) []netip.Addr {
	if strategy == C.DomainStrategyPreferIPv6 {
		return append(response6, response4...)
	} else {
		return append(response4, response6...)
	}
}

func (c *Client) storeCache(key dnsCacheKey, message *dns.Msg, timeToLive uint32) {
	if timeToLive == 0 {
		return
	}
	if c.dnsCache != nil {
		packed, err := message.Pack()
		if err == nil {
			expireAt := time.Now().Add(time.Second * time.Duration(timeToLive))
			c.dnsCache.SaveDNSCacheAsync(key.persistentName(), key.Name, key.Qtype, packed, expireAt, c.logger)
		}
		return
	}
	if c.cache == nil {
		return
	}
	if c.disableExpire {
		c.cache.Add(key, message.Copy())
	} else {
		c.cache.AddWithLifetime(key, message.Copy(), time.Second*time.Duration(timeToLive))
	}
}

func (c *Client) lookupToExchange(ctx context.Context, transport adapter.DNSTransport, name string, qType uint16, options adapter.DNSQueryOptions, responseChecker func(response *dns.Msg) bool) ([]netip.Addr, error) {
	question := dns.Question{
		Name:   name,
		Qtype:  qType,
		Qclass: dns.ClassINET,
	}
	message := dns.Msg{
		RecursionDesired: true,
		Question:         []dns.Question{question},
	}
	disableCache := c.disableCache || options.DisableCache
	if !disableCache {
		cachedAddresses, err := c.questionCache(ctx, transport, &message, options, responseChecker)
		if err != ErrNotCached {
			return cachedAddresses, err
		}
	}
	response, err := c.Exchange(ctx, transport, &message, options, responseChecker)
	if err != nil {
		return nil, err
	}
	if response.Rcode != dns.RcodeSuccess {
		return nil, RcodeError(response.Rcode)
	}
	return MessageToAddresses(response), nil
}

func (c *Client) questionCache(ctx context.Context, transport adapter.DNSTransport, message *dns.Msg, options adapter.DNSQueryOptions, responseChecker func(response *dns.Msg) bool) ([]netip.Addr, error) {
	question := message.Question[0]
	cacheKey := c.newCacheKey(transport, question, message, options)
	response, _, isStale := c.loadResponse(cacheKey)
	if response == nil {
		return nil, ErrNotCached
	}
	if isStale {
		if options.DisableOptimisticCache {
			return nil, ErrNotCached
		}
		c.backgroundRefreshDNS(ctx, transport, cacheKey, c.prepareExchangeMessage(message.Copy(), options), options)
	}
	if responseChecker != nil && !responseChecker(response) {
		logRejectedResponse(c.logger, ctx, response)
		return nil, ErrResponseRejectedCached
	}
	if isStale {
		logOptimisticResponse(c.logger, ctx, response)
	}
	if response.Rcode != dns.RcodeSuccess {
		return nil, RcodeError(response.Rcode)
	}
	return MessageToAddresses(response), nil
}

func (c *Client) loadResponse(key dnsCacheKey) (*dns.Msg, int, bool) {
	if c.dnsCache != nil {
		return c.loadPersistentResponse(key)
	}
	if c.cache == nil {
		return nil, 0, false
	}
	if c.disableExpire {
		response, loaded := c.cache.Get(key)
		if !loaded {
			return nil, 0, false
		}
		return response.Copy(), 0, false
	}
	response, expireAt, loaded := c.cache.GetWithLifetimeNoExpire(key)
	if !loaded {
		return nil, 0, false
	}
	timeNow := time.Now()
	if timeNow.After(expireAt) {
		if c.optimisticTimeout > 0 && timeNow.Before(expireAt.Add(c.optimisticTimeout)) {
			response = response.Copy()
			normalizeTTL(response, 1)
			return response, 0, true
		}
		c.cache.Remove(key)
		return nil, 0, false
	}
	nowTTL := max(int(expireAt.Sub(timeNow).Seconds()), 0)
	response = response.Copy()
	normalizeTTL(response, uint32(nowTTL))
	return response, nowTTL, false
}

func (c *Client) loadPersistentResponse(key dnsCacheKey) (*dns.Msg, int, bool) {
	rawMessage, expireAt, loaded := c.dnsCache.LoadDNSCache(key.persistentName(), key.Name, key.Qtype)
	if !loaded {
		return nil, 0, false
	}
	response := new(dns.Msg)
	err := response.Unpack(rawMessage)
	if err != nil {
		return nil, 0, false
	}
	if c.disableExpire {
		return response, 0, false
	}
	timeNow := time.Now()
	if timeNow.After(expireAt) {
		if c.optimisticTimeout > 0 && timeNow.Before(expireAt.Add(c.optimisticTimeout)) {
			normalizeTTL(response, 1)
			return response, 0, true
		}
		return nil, 0, false
	}
	nowTTL := max(int(expireAt.Sub(timeNow).Seconds()), 0)
	normalizeTTL(response, uint32(nowTTL))
	return response, nowTTL, false
}

func applyResponseOptions(question dns.Question, response *dns.Msg, options adapter.DNSQueryOptions) uint32 {
	if (question.Qtype == dns.TypeHTTPS || question.Qtype == dns.TypeSVCB) && (options.Strategy == C.DomainStrategyIPv4Only || options.Strategy == C.DomainStrategyIPv6Only) {
		for _, rr := range response.Answer {
			var content *dns.SVCB
			switch record := rr.(type) {
			case *dns.HTTPS:
				content = &record.SVCB
			case *dns.SVCB:
				content = record
			default:
				continue
			}
			content.Value = common.Filter(content.Value, func(it dns.SVCBKeyValue) bool {
				if options.Strategy == C.DomainStrategyIPv4Only {
					return it.Key() != dns.SVCB_IPV6HINT
				}
				return it.Key() != dns.SVCB_IPV4HINT
			})
		}
	}
	timeToLive := computeTimeToLive(response)
	if options.RewriteTTL != nil {
		timeToLive = *options.RewriteTTL
	}
	normalizeTTL(response, timeToLive)
	return timeToLive
}

func (c *Client) backgroundRefreshDNS(caller context.Context, transport adapter.DNSTransport, key dnsCacheKey, message *dns.Msg, options adapter.DNSQueryOptions) {
	refreshContext, release, admitted := c.admitBackgroundRefresh(caller)
	if !admitted {
		return
	}
	_, loaded := c.backgroundRefresh.LoadOrStore(key, struct{}{})
	if loaded {
		release()
		return
	}
	go func() {
		defer release()
		defer c.backgroundRefresh.Delete(key)
		timeout := options.Timeout
		if timeout == 0 {
			timeout = c.timeout
		}
		ctx := adapter.ContextWithDNSTransportTag(interrupt.ContextWithIsExternalConnection(refreshContext, false), transport.Tag())
		if _, policy := transport.(*dnsPolicyTransport); !policy {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, timeout)
			defer cancel()
		}
		var refreshQuery *encryptedDNSQuery
		if query := encryptedDNSQueryFrom(caller); query != nil {
			ctx, refreshQuery = query.router.observeEncryptedDNS(ctx)
			// Refresh can update general health. It has no selected client answer
			// to clear the temporary FakeIP state of a resolver.
		}
		response, err := c.exchangeToTransport(ctx, transport, message)
		usable := usableDNSResponse(response, err)
		refreshQuery.publish(refreshContext, usable, true)
		if err != nil {
			if c.logger != nil {
				c.logger.DebugContext(ctx, "optimistic refresh failed for ", FqdnToDomain(key.Name), ": ", err)
			}
			return
		}
		if response.Rcode != dns.RcodeSuccess && response.Rcode != dns.RcodeNameError {
			return
		}
		storeKey, storable := c.finishCacheKey(transport, key)
		if !storable {
			return
		}
		timeToLive := applyResponseOptions(key.Question, response, options)
		c.storeCache(storeKey, response, timeToLive)
		logRefreshedResponse(c.logger, ctx, response, timeToLive)
	}()
}

func (c *Client) prepareExchangeMessage(message *dns.Msg, options adapter.DNSQueryOptions) *dns.Msg {
	if options.RemoveClientSubnet {
		return removeClientSubnet(message)
	}
	clientSubnet := options.ClientSubnet
	if !clientSubnet.IsValid() {
		clientSubnet = c.clientSubnet
	}
	if clientSubnet.IsValid() {
		message = SetClientSubnet(message, clientSubnet)
	}
	return message
}

func stripDNSPadding(response *dns.Msg) {
	for _, record := range response.Extra {
		opt, isOpt := record.(*dns.OPT)
		if !isOpt {
			continue
		}
		opt.Option = common.Filter(opt.Option, func(it dns.EDNS0) bool {
			return it.Option() != dns.EDNS0PADDING
		})
	}
}

func (c *Client) exchangeToTransport(ctx context.Context, transport adapter.DNSTransport, message *dns.Msg) (*dns.Msg, error) {
	query, encrypted := beginEncryptedDNSAttempt(ctx, transport)
	response, err := transport.Exchange(ctx, message)
	query.record(ctx, encrypted, response, err)
	if err == nil {
		stripDNSPadding(response)
		return response, nil
	}
	if rcodeError, ok := errors.AsType[RcodeError](err); ok {
		return FixedResponseStatus(message, int(rcodeError)), nil
	}
	return nil, err
}

func (c *Client) exchangeToTransportAsync(ctx context.Context, transport adapter.DNSTransport, message *dns.Msg, callback func(response *dns.Msg, err error)) {
	query, encrypted := beginEncryptedDNSAttempt(ctx, transport)
	transport.ExchangeAsync(ctx, message, func(response *dns.Msg, err error) {
		query.record(ctx, encrypted, response, err)
		if err == nil {
			stripDNSPadding(response)
			callback(response, nil)
			return
		}
		if rcodeError, ok := errors.AsType[RcodeError](err); ok {
			callback(FixedResponseStatus(message, int(rcodeError)), nil)
			return
		}
		callback(nil, err)
	})
}

func MessageToAddresses(response *dns.Msg) []netip.Addr {
	return adapter.DNSResponseAddresses(response)
}

func FixedResponseStatus(message *dns.Msg, rcode int) *dns.Msg {
	return &dns.Msg{
		Id:                 message.Id,
		Response:           true,
		Authoritative:      true,
		RecursionDesired:   true,
		RecursionAvailable: true,
		Rcode:              rcode,
		Question:           message.Question,
	}
}

func FixedResponse(id uint16, question dns.Question, addresses []netip.Addr, timeToLive uint32) *dns.Msg {
	response := dns.Msg{
		Id:                 id,
		Response:           true,
		Authoritative:      true,
		RecursionDesired:   true,
		RecursionAvailable: true,
		Rcode:              dns.RcodeSuccess,
		Question:           []dns.Question{question},
	}
	for _, address := range addresses {
		if address.Is4() && question.Qtype == dns.TypeA {
			response.Answer = append(response.Answer, &dns.A{
				Hdr: dns.RR_Header{
					Name:   question.Name,
					Rrtype: dns.TypeA,
					Class:  dns.ClassINET,
					Ttl:    timeToLive,
				},
				A: address.AsSlice(),
			})
		} else if address.Is6() && question.Qtype == dns.TypeAAAA {
			response.Answer = append(response.Answer, &dns.AAAA{
				Hdr: dns.RR_Header{
					Name:   question.Name,
					Rrtype: dns.TypeAAAA,
					Class:  dns.ClassINET,
					Ttl:    timeToLive,
				},
				AAAA: address.AsSlice(),
			})
		}
	}
	return &response
}

func FixedResponseCNAME(id uint16, question dns.Question, record string, timeToLive uint32) *dns.Msg {
	response := dns.Msg{
		Id:                 id,
		Response:           true,
		Authoritative:      true,
		RecursionDesired:   true,
		RecursionAvailable: true,
		Rcode:              dns.RcodeSuccess,
		Question:           []dns.Question{question},
		Answer: []dns.RR{
			&dns.CNAME{
				Hdr: dns.RR_Header{
					Name:   question.Name,
					Rrtype: dns.TypeCNAME,
					Class:  dns.ClassINET,
					Ttl:    timeToLive,
				},
				Target: record,
			},
		},
	}
	return &response
}

func FixedResponseTXT(id uint16, question dns.Question, records []string, timeToLive uint32) *dns.Msg {
	response := dns.Msg{
		Id:                 id,
		Response:           true,
		Authoritative:      true,
		RecursionDesired:   true,
		RecursionAvailable: true,
		Rcode:              dns.RcodeSuccess,
		Question:           []dns.Question{question},
		Answer: []dns.RR{
			&dns.TXT{
				Hdr: dns.RR_Header{
					Name:   question.Name,
					Rrtype: dns.TypeA,
					Class:  dns.ClassINET,
					Ttl:    timeToLive,
				},
				Txt: records,
			},
		},
	}
	return &response
}

func FixedResponseMX(id uint16, question dns.Question, records []*net.MX, timeToLive uint32) *dns.Msg {
	response := dns.Msg{
		Id:                 id,
		Response:           true,
		Authoritative:      true,
		RecursionDesired:   true,
		RecursionAvailable: true,
		Rcode:              dns.RcodeSuccess,
		Question:           []dns.Question{question},
	}
	for _, record := range records {
		response.Answer = append(response.Answer, &dns.MX{
			Hdr: dns.RR_Header{
				Name:   question.Name,
				Rrtype: dns.TypeA,
				Class:  dns.ClassINET,
				Ttl:    timeToLive,
			},
			Preference: record.Pref,
			Mx:         record.Host,
		})
	}
	return &response
}
