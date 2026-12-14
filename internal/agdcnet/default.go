package agdcnet

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"slices"
	"strings"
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
	"golang.org/x/sync/singleflight"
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

	// maxServFailCacheTTL is the maximum TTL for negative cache entry with
	// [dns.RcodeServerFailure].
	//
	// See https://datatracker.ietf.org/doc/html/rfc2308.
	maxServFailCacheTTL = 30
)

// DefaultRDNSResolverConfig is the configuration for [*DefaultRDNSResolver].
type DefaultRDNSResolverConfig struct {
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
	clock   timeutil.Clock
	ups     *proxy.UpstreamConfig
	queries *singleflight.Group

	// cache maps string representations of [netip.Addr] to [cachedPTR] values.
	cache *cache.Cache
}

// NewDefaultRDNSResolver returns a properly initialized *DefaultRDNSResolver.
// conf must be non-nil and valid.
func NewDefaultRDNSResolver(conf *DefaultRDNSResolverConfig) (r *DefaultRDNSResolver) {
	return &DefaultRDNSResolver{
		clock:   conf.Clock,
		ups:     conf.UpstreamConfig,
		cache:   cache.New(defaultCacheTTL, defaultCacheCleanupIvl),
		queries: &singleflight.Group{},
	}
}

// type check
var _ RDNSResolver = (*DefaultRDNSResolver)(nil)

// LookupPTR implements the [RDNSResolver] interface for *DefaultRDNSResolver.
// ctx must contain a logger accessible with [slogutil.LoggerFromContext].  It
// is safe for concurrent use.
func (r *DefaultRDNSResolver) LookupPTR(
	ctx context.Context,
	addr netip.Addr,
) (ptrs []*PTR, err error) {
	v, err, _ := r.queries.Do(addr.String(), func() (v any, err error) {
		return r.lookupPTR(ctx, addr)
	})

	if err != nil {
		// Don't wrap the error, because it is informative enough as is.
		return nil, err
	}

	ptrs, ok := v.([]*PTR)
	if !ok {
		panic(fmt.Errorf("bad type for singleflight result: %T(%[1]v)", v))
	}

	return ptrs, nil
}

// lookupPTR sends actual rDNS request and converts its result to valid PTR
// values.  It is intended to be run in a singleflight group.
func (r *DefaultRDNSResolver) lookupPTR(
	ctx context.Context,
	addr netip.Addr,
) (ptrs []*PTR, err error) {
	ptrs, ok := r.replyFromCache(addr)
	if ok {
		if ptrs == nil {
			return nil, errors.ErrNoValue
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

	if len(entry.ptrs) == 0 {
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

	req := (&dns.Msg{}).SetQuestion(dns.Fqdn(rAddr), dns.TypePTR)
	req.Compress = true

	// TODO(m.kazantsev):  Export the [proxy.UpstreamConfig] methods for
	// choosing upstreams.
	resp, ups, err := upstream.ExchangeParallel(ctx, r.ups.Upstreams, req)
	if err != nil {
		l.ErrorContext(ctx, "sending ptr dns request", slogutil.KeyError, err)

		return nil, fmt.Errorf("sending ptr dns request: %w", err)
	}

	l.DebugContext(ctx, "rdns response upstream", "upstream", ups.Address(), "rcode", resp.Rcode)

	err = validate.Equal("response code", resp.Rcode, dns.RcodeSuccess)
	if err == nil {
		return resp, nil
	}

	// TODO(f.setrakov): Consider improving negative caching behavior.
	r.cacheResponse(addr, calculateBadRCodeTTL(resp), nil)

	rCodeStr := dns.RcodeToString[resp.Rcode]

	l.ErrorContext(ctx, "bad resp rcode", slogutil.KeyError, err, "rcode", rCodeStr)

	// Don't wrap the error, because it is informative enough as is.
	return nil, err
}

// calculateBadRCodeTTL returns the cache TTL for unsuccessful responses.  Zero
// TTL means the response must not be cached.  resp must not be nil.
func calculateBadRCodeTTL(resp *dns.Msg) (ttl time.Duration) {
	maxTTL, ok := isNegativeCachable(resp)
	if !ok {
		return 0
	}

	var minTTL uint32 = math.MaxUint32
	for _, rrSet := range [...][]dns.RR{resp.Answer, resp.Ns, resp.Extra} {
		for _, rr := range rrSet {
			h := rr.Header()
			if h.Rrtype == dns.TypeOPT {
				continue
			}

			minTTL = min(minTTL, h.Ttl)
		}
	}

	if maxTTL != 0 {
		minTTL = min(minTTL, maxTTL)
	}

	if minTTL == math.MaxUint32 {
		return 0
	}

	return time.Duration(minTTL) * time.Second
}

// isNegativeCachable returns true if msg should be cached according to RFC2308.
// maxTTL is an upper TTL limit for msg caching, if any.  msg must not be nil.
//
// See https://datatracker.ietf.org/doc/html/rfc2308.
func isNegativeCachable(msg *dns.Msg) (maxTTL uint32, ok bool) {
	if msg.Truncated || len(msg.Question) != 1 {
		return 0, false
	}

	switch msg.Rcode {
	case dns.RcodeServerFailure:
		maxTTL = maxServFailCacheTTL
	case dns.RcodeNameError:
		hasSOA := false
		for _, rr := range msg.Ns {
			switch rr.Header().Rrtype {
			case dns.TypeNS:
				return 0, false
			case dns.TypeSOA:
				hasSOA = true
			}
		}

		if !hasSOA {
			return 0, false
		}
	default:
		return 0, false
	}

	return maxTTL, true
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
	// TODO(f.setrakov): Consider better handling for non PTR records.
	for i, ans := range resp.Answer {
		ptr, ok := ans.(*dns.PTR)
		if !ok {
			continue
		}

		if !dns.IsFqdn(ptr.Ptr) {
			errs = append(errs, fmt.Errorf("answer: at index %d: %q is not a fqdn", i, ptr.Ptr))

			continue
		}

		err = netutil.ValidateHostname(strings.TrimSuffix(ptr.Ptr, "."))
		if err != nil {
			errs = append(errs, fmt.Errorf("answer: at index %d: %w", i, err))

			continue
		}

		ttl := time.Duration(ptr.Hdr.Ttl) * time.Second

		ptrs = append(ptrs, &PTR{Hostname: ptr.Ptr, TTL: ttl})
	}

	ptrs = normalizeTTLs(ptrs)
	if len(ptrs) > 0 {
		r.cacheResponse(addr, 0, ptrs)

		return ptrs, nil
	}

	l.DebugContext(ctx, "no valid ptr dns responses were received", "addr", addr)

	r.cacheResponse(addr, defaultCacheTTL, nil)

	if err = errors.Join(errs...); err == nil {
		err = errors.ErrNoValue
	}

	return nil, fmt.Errorf("ptr responses for %s: %w", addr, err)
}

// cachedPTR is the cached answer.  In case of negative caching, ptrs is nil.
type cachedPTR struct {
	until time.Time
	ptrs  []*PTR
}

// cacheResponse stores ptrs for its minimum TTL, or for defaultTTL if ptrs is
// nil or empty.  TTL values in ptrs must be normalized.  ptrs elements must not
// be nil.
func (r *DefaultRDNSResolver) cacheResponse(
	addr netip.Addr,
	defaultTTL time.Duration,
	ptrs []*PTR,
) {
	var ttl time.Duration
	if len(ptrs) > 0 {
		ttl = ptrs[0].TTL
	} else {
		ttl = defaultTTL
	}

	// Records with zero time-to-live are valid for current request, but must
	// not be cached.
	if ttl == 0 {
		return
	}

	entry := cachedPTR{
		until: r.clock.Now().Add(ttl),
		ptrs:  ptrs,
	}

	r.cache.Set(addr.String(), entry, ttl)
}

// normalizeTTLs sets all the time-to-live values in orig to the minimum value.
func normalizeTTLs(orig []*PTR) (ptrs []*PTR) {
	switch len(orig) {
	case 0:
		return nil
	case 1:
		return orig
	default:
		// Go on.
	}

	ptrs = orig
	minTTL := slices.MinFunc(ptrs, func(a, b *PTR) (res int) {
		return cmp.Compare(a.TTL, b.TTL)
	}).TTL

	for _, p := range ptrs {
		p.TTL = minTTL
	}

	return ptrs
}
