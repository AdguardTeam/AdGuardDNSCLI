package agdcnet

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/golibs/netutil"
	"github.com/AdguardTeam/golibs/timeutil"
	"github.com/AdguardTeam/golibs/validate"
	"github.com/miekg/dns"
	"github.com/patrickmn/go-cache"
)

const (
	// defaultCacheTTL is the default TTL for negative responses.
	//
	// TODO(m.kazantsev):  Use the TTL from responses for that.
	defaultCacheTTL = 5 * time.Minute

	// defaultCacheCleanupIvl is the default cache cleanup interval.
	//
	// TODO(e.burkov):  Consider making configurable.
	defaultCacheCleanupIvl = 1 * time.Minute
)

// PTR is a reverse DNS lookup result.
type PTR struct {
	// Hostname is the FQDN part of PTR record.
	Hostname string

	// TTL is a time-to-live value for PTR record.
	TTL time.Duration
}

// RDNSResolver describes the entity that resolves reverse DNS queries.
//
// TODO(f.setrakov): Use.
type RDNSResolver interface {
	// LookupPTR performs rDNS query for given addr and returns result PTR.
	// Returned PTRs must not be modified.
	LookupPTR(ctx context.Context, addr netip.Addr) (ptrs []*PTR, err error)
}

// RDNSResolverConfig is the configuration for [*DefaultRDNSResolver].
type RDNSResolverConfig struct {
	// Clock is used to determine the remaining TTL of cache entries.  It must
	// not be nil.
	Clock timeutil.Clock

	// UpstreamConfig is the configuration for the upstream resolver used for
	// reverse DNS lookups.  It must be valid according to
	// [proxy.ValidatePrivateConfig].
	UpstreamConfig *proxy.UpstreamConfig
}

// DefaultRDNSResolver is the default [RDNSResolver] implementation, that
// resolves rDNS requests using given upstream configuration.
type DefaultRDNSResolver struct {
	clock timeutil.Clock
	ups   *proxy.UpstreamConfig

	// cache maps string representations of [netip.Addr] to [cachedPTR] values.
	cache *cache.Cache
}

// NewDefaultRDNSResolver returns a properly initialized *DefaultRDNSResolver.
// conf must be non-nil and valid.
func NewDefaultRDNSResolver(conf *RDNSResolverConfig) (r *DefaultRDNSResolver) {
	return &DefaultRDNSResolver{
		clock: conf.Clock,
		ups:   conf.UpstreamConfig,
		cache: cache.New(defaultCacheTTL, defaultCacheCleanupIvl),
	}
}

// type check
var _ RDNSResolver = (*DefaultRDNSResolver)(nil)

// LookupPTR implements the [RDNSResolver] interface for *DefaultRDNSResolver.
// ctx must contain a logger accessible with [slogutil.LoggerFromContext].
func (r *DefaultRDNSResolver) LookupPTR(
	ctx context.Context,
	addr netip.Addr,
) (ptrs []*PTR, err error) {
	ptrs, ok := r.replyFromCache(addr)
	if ok {
		if ptrs == nil {
			return nil, errors.Error("no valid response was received from dns")
		}

		return ptrs, nil
	}

	l := slogutil.MustLoggerFromContext(ctx)

	resp, err := r.sendDNSRequest(ctx, l, addr)
	if err != nil {
		// Don't wrap the error, because it is informative enough as is.
		return nil, err
	}

	return r.ptrFromResponse(ctx, l, resp, addr)
}

// replyFromCache returns copies of the cached PTRs with their remaining TTL.
func (r *DefaultRDNSResolver) replyFromCache(addr netip.Addr) (ptrs []*PTR, ok bool) {
	value, ok := r.cache.Get(addr.String())
	if !ok {
		return nil, false
	}

	entry, ok := value.(cachedPTR)
	if !ok {
		panic(fmt.Errorf("unexpected type of cache item: %T(%[1]v)", value))
	}

	ttl := entry.until.Sub(r.clock.Now())
	if ttl <= 0 {
		return nil, false
	}

	if entry.ptrs == nil {
		return nil, true
	}

	ptrs = make([]*PTR, 0, len(entry.ptrs))
	for _, p := range entry.ptrs {
		ptrs = append(ptrs, &PTR{
			Hostname: p.Hostname,
			TTL:      ttl,
		})
	}

	return ptrs, true
}

// sendDNSRequest sends a DNS request to resolve addr.  l must not be nil.
func (r *DefaultRDNSResolver) sendDNSRequest(
	ctx context.Context,
	l *slog.Logger,
	addr netip.Addr,
) (resp *dns.Msg, err error) {
	// TODO(m.kazantsev):  Add a helper which accepts [netip.Addr] to golibs.
	rAddr, err := netutil.IPToReversedAddr(net.IP(addr.AsSlice()))
	if err != nil {
		l.ErrorContext(ctx, "failed to reverse addr", "addr", addr, slogutil.KeyError, err)

		return nil, fmt.Errorf("reversing addr: %w", err)
	}

	req := &dns.Msg{
		Id:       dns.Id(),
		Compress: true,
		Question: []dns.Question{{
			Name:   dns.Fqdn(rAddr),
			Qtype:  dns.TypePTR,
			Qclass: dns.ClassINET,
		}},
	}

	// TODO(m.kazantsev):  Export the [proxy.UpstreamConfig] methods for
	// choosing upstreams.
	resp, ups, err := upstream.ExchangeParallel(ctx, r.ups.Upstreams, req)
	if err != nil {
		l.ErrorContext(ctx, "sending ptr dns request", slogutil.KeyError, err)

		return nil, fmt.Errorf("sending ptr dns request: %w", err)
	}

	l.DebugContext(ctx, "rdns response upstream", "upstream", ups.Address(), "rcode", resp.Rcode)

	err = validate.Equal("response code", resp.Rcode, dns.RcodeSuccess)
	if err != nil {
		r.cacheResponse(addr, nil)

		rCodeStr := dns.RcodeToString[resp.Rcode]

		l.ErrorContext(ctx, "bad resp rcode", slogutil.KeyError, err, "rcode", rCodeStr)

		// Don't wrap the error, because it is informative enough as is.
		return nil, err
	}

	return resp, nil
}

// ptrFromResponse extracts all the valid PTR records from resp and normalizes
// their TTL values.  l and resp must not be nil.
func (r *DefaultRDNSResolver) ptrFromResponse(
	ctx context.Context,
	l *slog.Logger,
	resp *dns.Msg,
	addr netip.Addr,
) (ptrs []*PTR, err error) {
	var errs []error

	for i, ans := range resp.Answer {
		ptr, ok := ans.(*dns.PTR)
		if !ok {
			continue
		}

		ttl := time.Duration(ptr.Hdr.Ttl) * time.Second
		err = validate.NotEmpty("ptr ttl", ttl)
		if err != nil {
			errs = append(errs, fmt.Errorf("answer: at index %d: %w", i, err))

			continue
		}

		ptrs = append(ptrs, &PTR{Hostname: ptr.Ptr, TTL: ttl})
	}

	ptrs = normalizeTTLs(ptrs)

	if len(ptrs) > 0 {
		r.cacheResponse(addr, ptrs)

		return ptrs, nil
	}

	l.ErrorContext(ctx, "no valid ptr dns responses were received", "addr", addr)

	r.cacheResponse(addr, nil)

	if err = errors.Join(errs...); err == nil {
		err = errors.ErrNoValue
	}

	return nil, fmt.Errorf("ptr responses for %s: %w", addr, err)
}

// cachedPTR is a cached answer.  Zero ptr represents a negative response.
type cachedPTR struct {
	until time.Time
	ptrs  []*PTR
}

// cacheResponse stores ptrs for its minimum TTL, or for defaultCacheTTL if
// ptrs is nil or empty.  ttl values in ptrs must be normalized.
func (r *DefaultRDNSResolver) cacheResponse(addr netip.Addr, ptrs []*PTR) {
	var ttl time.Duration
	if ptrs == nil {
		ttl = defaultCacheTTL
	} else {
		ttl = ptrs[0].TTL
	}

	r.cache.Set(addr.String(), cachedPTR{until: r.clock.Now().Add(ttl), ptrs: ptrs}, ttl)
}

// normalizeTTLs sets all the time-to-live values in orig to the minimum value.
func normalizeTTLs(orig []*PTR) (ptrs []*PTR) {
	if orig == nil {
		return nil
	}

	ptrs = orig

	ttl := ptrs[0].TTL
	for i := 1; i < len(ptrs); i++ {
		if ptrs[i].TTL < ttl {
			ttl = ptrs[i].TTL
		}
	}

	for i := 0; i < len(ptrs); i++ {
		ptrs[i].TTL = ttl
	}

	return ptrs
}
