package macdb

import (
	"context"
	"log/slog"
	"net/netip"
	"sync"

	"github.com/AdguardTeam/AdGuardDNSCLI/internal/agdcnet"
	"github.com/AdguardTeam/AdGuardDNSCLI/internal/client"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/golibs/netutil/arp"
	"github.com/AdguardTeam/golibs/service"
)

// CacheConfig is the configuration structure for Cache.
type CacheConfig struct {
	// ARP is used to interact with the system's ARP table for MAC address
	// resolution.  It must not be nil.
	ARP arp.Interface

	// Logger is used to log cache operations.  It must not be nil.
	Logger *slog.Logger
}

// Cache is a MAC address cache that maintains a mapping between IP addresses
// and their corresponding MAC addresses through interaction with the ARP table.
//
// TODO(m.kazantsev):  Use.
type Cache struct {
	arp    arp.Interface
	logger *slog.Logger

	// tableMu protects table.
	tableMu *sync.RWMutex
	table   map[netip.Addr]agdcnet.MAC

	// refreshMu protects the refresh operation to ensure only one refresh
	// occurs at a time.
	refreshMu *sync.Mutex
}

// NewCache creates a new instance of *Cache.  conf must be non-nil and valid.
func NewCache(conf *CacheConfig) (c *Cache) {
	return &Cache{
		arp:       conf.ARP,
		logger:    conf.Logger,
		tableMu:   &sync.RWMutex{},
		refreshMu: &sync.Mutex{},
		table:     map[netip.Addr]agdcnet.MAC{},
	}
}

// updateTable updates the internal cache with the MAC addresses from the given
// ARP table.  If table is nil, the internal cache is cleared.
func (c *Cache) updateTable(ctx context.Context, table *arp.Table) {
	if table == nil {
		c.tableMu.Lock()
		defer c.tableMu.Unlock()

		clear(c.table)

		return
	}

	newTable := make(map[netip.Addr]agdcnet.MAC)

	for _, n := range table.Neighbors {
		mac, err := agdcnet.NewMACFromHardwareAddr(n.MAC)
		if err != nil {
			c.logger.ErrorContext(
				ctx,
				"failed to parse mac address",
				"ip", n.IP,
				slogutil.KeyError, err,
			)

			continue
		}

		newTable[n.IP.Unmap()] = mac
	}

	c.tableMu.Lock()
	defer c.tableMu.Unlock()

	// TODO(m.kazantsev): Consider merging the new table with the existing one.
	c.table = newTable
}

// type check
var _ service.Refresher = (*Cache)(nil)

// Refresh implements the [service.Refresher] interface for *Cache.
func (c *Cache) Refresh(ctx context.Context) (err error) {
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()

	table, err := c.arp.Table(ctx)
	// According to the documentation, some implementations of the
	// [arp.Interface] may return a non-nil error together with a valid ARP
	// table.
	if err != nil {
		if table == nil {
			// Do not wrap the error, because it is informative enough as is.
			return err
		}

		c.logger.WarnContext(ctx, "non-nil error while retrieving arp table", slogutil.KeyError, err)
	}

	c.updateTable(ctx, table)

	return nil
}

// type check
var _ client.MACSource = (*Cache)(nil)

// MAC implements the [client.MACSource] interface for *Cache.
func (c *Cache) MAC(_ context.Context, addr netip.Addr) (m agdcnet.MAC) {
	c.tableMu.RLock()
	defer c.tableMu.RUnlock()

	return c.table[addr]
}
