package macdb_test

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/AdguardTeam/AdGuardDNSCLI/internal/agdcnet"
	"github.com/AdguardTeam/AdGuardDNSCLI/internal/macdb"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/golibs/netutil"
	"github.com/AdguardTeam/golibs/netutil/arp"
	"github.com/AdguardTeam/golibs/testutil"
	"github.com/AdguardTeam/golibs/timeutil"
	"github.com/stretchr/testify/require"
)

// Test variables for the MAC cache tests.
var (
	testLogger = slogutil.NewDiscardLogger()
	testClock  = timeutil.SystemClock{}
	testAddr   = netutil.IPv4Localhost()
	testHw     = net.HardwareAddr{0x00, 0x01, 0x02, 0x03, 0x04, 0x05}
)

// Test constants for the MAC cache tests.
const (
	testTimeout    = 1 * time.Second
	testRefreshIvl = 1 * time.Minute
)

func TestCache_Start(t *testing.T) {
	t.Parallel()

	wantMAC, err := agdcnet.NewMACFromHardwareAddr(testHw)
	require.NoError(t, err)

	static := arp.NewStatic(&arp.StaticConfig{
		Neighbors: []*arp.Neighbor{{
			IP:  testAddr,
			MAC: testHw,
		}},
	})

	c := macdb.NewCache(&macdb.CacheConfig{
		ARP:        static,
		Clock:      testClock,
		Logger:     testLogger,
		RefreshIvl: testRefreshIvl,
	})

	ctx := testutil.ContextWithTimeout(t, testTimeout)
	err = c.Start(ctx)
	require.NoError(t, err)
	testutil.CleanupAndRequireSuccess(t, func() (err error) {
		return c.Shutdown(ctx)
	})

	mac := c.MAC(ctx, testAddr)
	require.Equal(t, wantMAC, mac)
}

func TestCache_Refresh(t *testing.T) {
	t.Parallel()

	wantMAC, err := agdcnet.NewMACFromHardwareAddr(testHw)
	require.NoError(t, err)

	neighbor := &arp.Neighbor{
		IP:  testAddr,
		MAC: testHw,
	}

	static := arp.NewStatic(&arp.StaticConfig{
		Neighbors: []*arp.Neighbor{neighbor},
	})

	c := macdb.NewCache(&macdb.CacheConfig{
		ARP:        static,
		Clock:      testClock,
		Logger:     testLogger,
		RefreshIvl: testRefreshIvl,
	})

	ctx := testutil.ContextWithTimeout(t, testTimeout)
	err = c.Refresh(ctx)
	require.NoError(t, err)

	mac := c.MAC(ctx, testAddr)
	require.Equal(t, wantMAC, mac)

	newHw := net.HardwareAddr{0x00, 0x01, 0x02, 0x03, 0x04, 0x06}
	neighbor.MAC = newHw
	wantMAC, err = agdcnet.NewMACFromHardwareAddr(newHw)
	require.NoError(t, err)

	err = c.Refresh(ctx)
	require.NoError(t, err)

	mac = c.MAC(ctx, testAddr)
	require.Equal(t, wantMAC, mac)
}

func TestCache_MAC(t *testing.T) {
	t.Parallel()

	wantMAC, err := agdcnet.NewMACFromHardwareAddr(testHw)
	require.NoError(t, err)

	static := arp.NewStatic(&arp.StaticConfig{
		Neighbors: []*arp.Neighbor{{
			IP:  testAddr,
			MAC: testHw,
		}},
	})

	c := macdb.NewCache(&macdb.CacheConfig{
		ARP:        static,
		Clock:      testClock,
		Logger:     testLogger,
		RefreshIvl: testRefreshIvl,
	})

	ctx := testutil.ContextWithTimeout(t, testTimeout)
	err = c.Refresh(ctx)
	require.NoError(t, err)
	testutil.CleanupAndRequireSuccess(t, func() (err error) {
		return c.Shutdown(ctx)
	})

	testCases := []struct {
		addr netip.Addr
		name string
		want agdcnet.MAC
	}{{
		name: "success",
		addr: testAddr,
		want: wantMAC,
	}, {
		name: "not_found",
		addr: testAddr.Next(),
		want: agdcnet.MAC{},
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mac := c.MAC(ctx, tc.addr)
			require.Equal(t, tc.want, mac)
		})
	}
}
