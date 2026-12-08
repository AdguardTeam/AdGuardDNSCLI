package macdb

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/AdguardTeam/AdGuardDNSCLI/internal/agdcnet"
	"github.com/AdguardTeam/AdGuardDNSCLI/internal/client"
	"github.com/AdguardTeam/golibs/contextutil"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/golibs/netutil/arp"
	"github.com/AdguardTeam/golibs/service"
	"github.com/AdguardTeam/golibs/timeutil"
)

// CacheConfig is the configuration structure for Cache.
type CacheConfig struct {
	// ARP is used to interact with the system's ARP table for MAC address
	// resolution.  It must not be nil.
	ARP arp.Interface

	// Clock is used for time-related operations of the refresher.  If it is
	// nil, [timeutil.SystemClock] is used.
	Clock timeutil.ClockAfter

	// Logger is used to log cache operations.  It must not be nil.
	Logger *slog.Logger

	// RefreshIvl specifies how often the cache should refresh its entries from
	// the ARP table.  It must be positive.
	RefreshIvl time.Duration
}

// Cache is a MAC address cache that maintains a mapping between IP addresses
// and their corresponding MAC addresses through interaction with the ARP table.
//
// TODO(m.kazantsev):  Use.
type Cache struct {
	arp       arp.Interface
	logger    *slog.Logger
	refresher *service.RefreshWorker

	// mu protects table.
	mu    *sync.RWMutex
	table map[netip.Addr]agdcnet.MAC
}

// NewCache creates a new instance of *Cache.  conf must be non-nil and valid.
func NewCache(conf *CacheConfig) (c *Cache) {
	c = &Cache{
		arp:    conf.ARP,
		logger: conf.Logger,
		mu:     &sync.RWMutex{},
		table:  make(map[netip.Addr]agdcnet.MAC),
	}

	rw := service.NewRefreshWorker(&service.RefreshWorkerConfig{
		Clock: cmp.Or[timeutil.ClockAfter](conf.Clock, timeutil.SystemClock{}),
		// TODO(m.kazantsev): Consider making the timeout configurable.
		ContextConstructor: contextutil.NewTimeoutConstructor(10 * time.Second),
		Schedule:           timeutil.NewConstSchedule(conf.RefreshIvl),
		Refresher:          c,
	})

	c.refresher = rw

	return c
}

// type check
var _ service.Interface = (*Cache)(nil)

// Start implements the [service.Interface] interface for *Cache. It initializes
// the cache by fetching the current ARP table and populating the internal cache
// with the MAC addresses corresponding to the IP addresses found in the ARP
// table.
func (c *Cache) Start(ctx context.Context) (err error) {
	err = c.Refresh(ctx)
	if err != nil {
		// Do not wrap the error, because is is informative enough as is.
		return err
	}

	_ = c.refresher.Start(ctx)

	return nil
}

// updateTable updates the internal cache with the MAC addresses from the given
// ARP table.  If table is nil, the internal cache is cleared.
func (c *Cache) updateTable(ctx context.Context, table *arp.Table) {
	if table == nil {
		c.mu.Lock()
		c.table = make(map[netip.Addr]agdcnet.MAC)
		c.mu.Unlock()

		return
	}

	newTable := make(map[netip.Addr]agdcnet.MAC)

	for _, neighbour := range table.Neighbors {
		mac, err := agdcnet.NewMACFromHardwareAddr(neighbour.MAC)
		if err != nil {
			c.logger.ErrorContext(
				ctx,
				"failed to parse mac address",
				"ip", neighbour.IP,
				slogutil.KeyError, err,
			)

			continue
		}

		newTable[neighbour.IP.Unmap()] = mac
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	c.table = newTable
}

// Shutdown implements the [service.Interface] interface for *Cache.
func (c *Cache) Shutdown(ctx context.Context) (err error) {
	err = c.refresher.Shutdown(ctx)
	if err != nil {
		c.logger.ErrorContext(ctx, "failed to shutdown refresh worker", slogutil.KeyError, err)

		return fmt.Errorf("shutting down refresh worker: %w", err)
	}

	return nil
}

// type check
var _ service.Refresher = (*Cache)(nil)

// Refresh implements the [service.Refresher] interface for *Cache.
func (c *Cache) Refresh(ctx context.Context) (err error) {
	table, err := c.arp.Table(ctx)
	// According to the documentation, some implementations of the
	// [arp.Interface] may return a non-nil error together with a valid ARP
	// table.
	if err != nil && table == nil {
		c.logger.InfoContext(ctx, "failed to get arp table", slogutil.KeyError, err)

		return err
	}

	c.updateTable(ctx, table)

	return nil
}

// type check
var _ client.MACSource = (*Cache)(nil)

// MAC implements the [client.MACSource] interface for *Cache.
func (c *Cache) MAC(_ context.Context, addr netip.Addr) (m agdcnet.MAC) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	m = c.table[addr]

	return m
}
