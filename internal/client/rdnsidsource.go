package client

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/AdguardTeam/AdGuardDNSCLI/internal/agdcnet"
	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/timeutil"
	"github.com/AdguardTeam/golibs/validate"
	"github.com/patrickmn/go-cache"
)

const (
	// defaultCacheTTL is the default cache TTL.
	defaultCacheTTL = 5 * time.Minute

	// defaultCacheCleanupIvl is the default cache cleanup interval.
	//
	// TODO(f.setrakov):  Consider making configurable.
	defaultCacheCleanupIvl = 1 * time.Minute
)

// RDNSIDSourceConfig is the configuration for [RDNSIDSource].
type RDNSIDSourceConfig struct {
	// RDNSResolver is used to resolve rDNS requests.  It must not be nil.
	RDNSResolver agdcnet.RDNSResolver

	// Clock is used for determining the validity of IDs.  It must not be nil.
	Clock timeutil.Clock
}

// RDNSIDSource is an [HumanIDSource] that assigns HumanIDs based on the
// hostname obtained from reverse DNS lookups of IP addresses.
type RDNSIDSource struct {
	resolver agdcnet.RDNSResolver
	clock    timeutil.Clock

	// mu serializes duplication check operation.
	mu *sync.Mutex

	// cache stores HumanID to avoid duplicated IDs.  The values are the
	// time until HumanID is valid and address for which this ID is valid.
	//
	// TODO(f.setrakov): Consider deduplicate.
	cache *cache.Cache
}

// humanIDLease represents a single lease of human ID.  It is used to prevent
// clients with different IP and equal hostnames using same human IDs.
type humanIDLease struct {
	addr  netip.Addr
	until time.Time
}

// NewRDNSIDSource returns properly initialized *RDNSIDSource.  conf must be
// non-nil and valid.
func NewRDNSIDSource(conf *RDNSIDSourceConfig) (r *RDNSIDSource) {
	return &RDNSIDSource{
		resolver: conf.RDNSResolver,
		clock:    conf.Clock,
		mu:       &sync.Mutex{},
		cache:    cache.New(defaultCacheTTL, defaultCacheCleanupIvl),
	}
}

// type check
var _ HumanIDSource = (*RDNSIDSource)(nil)

// Identify implements the [HumanIDSource] interface for *RDNSIDSource.  ctx
// must contain a logger accessible with [slogutil.LoggerFromContext].
func (r *RDNSIDSource) Identify(
	ctx context.Context,
	addr netip.Addr,
) (id *ValidHumanID, err error) {
	ptrs, err := r.resolver.LookupPTR(ctx, addr)
	if err != nil {
		return nil, fmt.Errorf("looking up ptr: %w", err)
	}

	var errs []error
	now := r.clock.Now()
	for i, p := range ptrs {
		var (
			hid HumanID
			ttl time.Duration
		)
		hid, ttl, err = r.humanIDFromPTR(p, addr, now)
		if err != nil {
			errs = append(errs, fmt.Errorf("parsing ptr: at index %d: %w", i, err))

			continue
		}

		return &ValidHumanID{
			ID:    hid,
			Until: now.Add(ttl),
		}, nil
	}

	err = errors.Join(errs...)
	if err == nil {
		err = errors.ErrNoValue
	}

	return nil, fmt.Errorf("identifying %s: %w", addr, err)
}

// humanIDFromPTR converts a PTR record into a HumanID.  ptr must not be nil.
func (r *RDNSIDSource) humanIDFromPTR(
	ptr *agdcnet.PTR,
	addr netip.Addr,
	now time.Time,
) (id HumanID, ttl time.Duration, err error) {
	err = validate.NotEmpty("ptr ttl", ptr.TTL)
	if err != nil {
		// Don't wrap the error, because it is informative enough as is.
		return "", 0, err
	}

	id, err = fqdnToHumanID(ptr.Hostname)
	if err != nil {
		return "", 0, fmt.Errorf("converting fqdn: %w", err)
	}

	err = r.checkDuplicates(id, addr, now, ptr.TTL)
	if err != nil {
		return "", 0, fmt.Errorf("human id %q: %w", id, err)
	}

	return id, ptr.TTL, nil
}

// checkDuplicates checks if id has already been taken for another addr.  If it
// is, the [errors.ErrDuplicated] error is returned. Otherwise, id is indexed
// for the duration of ttl since now.
func (r *RDNSIDSource) checkDuplicates(
	id HumanID,
	addr netip.Addr,
	now time.Time,
	ttl time.Duration,
) (err error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	v, ok := r.cache.Get(string(id))
	if ok {
		var lease humanIDLease
		lease, ok = v.(humanIDLease)
		if !ok {
			panic(fmt.Errorf("unexpected type of cache item: %T(%[1]v)", v))
		}

		if lease.until.After(now) && lease.addr != addr {
			return errors.ErrDuplicated
		}
	}

	lease := humanIDLease{
		addr:  addr,
		until: now.Add(ttl),
	}

	r.cache.Set(string(id), lease, ttl)

	return nil
}
