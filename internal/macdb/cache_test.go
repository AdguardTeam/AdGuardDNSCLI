package macdb_test

import (
	"cmp"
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
	"github.com/stretchr/testify/require"
)

// Test variables for the MAC cache tests.
var (
	testLogger        = slogutil.NewDiscardLogger()
	testAddr          = netutil.IPv4Localhost()
	testHardwareAddr  = net.HardwareAddr{0x00, 0x01, 0x02, 0x03, 0x04, 0x05}
	testHardwareAddr2 = net.HardwareAddr{0x00, 0x01, 0x02, 0x03, 0x04, 0x06}
)

// testTimeout is the common timeout for tests and contexts.
const testTimeout = 1 * time.Second

func TestCache_Refresh(t *testing.T) {
	t.Parallel()

	wantMAC, err := agdcnet.NewMACFromHardwareAddr(testHardwareAddr)
	require.NoError(t, err)

	neighbor := &arp.Neighbor{
		IP:  testAddr,
		MAC: testHardwareAddr,
	}

	static := arp.NewStatic(&arp.StaticConfig{
		Neighbors: []*arp.Neighbor{neighbor},
	})

	c := newTestMACDB(t, &macdb.CacheConfig{ARP: static})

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

// TODO(m.kazantsev):  Consider adding a test for when the table is cleared
// because the returned ARP table is empty.
func TestCache_MAC(t *testing.T) {
	t.Parallel()

	wantMAC, err := agdcnet.NewMACFromHardwareAddr(testHardwareAddr)
	require.NoError(t, err)

	wantMAC2, err := agdcnet.NewMACFromHardwareAddr(testHardwareAddr2)
	require.NoError(t, err)

	addr2 := testAddr.Next()

	static := arp.NewStatic(&arp.StaticConfig{
		Neighbors: []*arp.Neighbor{{
			IP:  testAddr,
			MAC: testHardwareAddr,
		}, {
			IP:  addr2,
			MAC: testHardwareAddr2,
		}, {
			IP:  addr2,
			MAC: net.HardwareAddr{},
		}},
	})

	c := newTestMACDB(t, &macdb.CacheConfig{ARP: static})

	ctx := testutil.ContextWithTimeout(t, testTimeout)
	err = c.Refresh(ctx)
	require.NoError(t, err)

	testCases := []struct {
		addr netip.Addr
		name string
		want agdcnet.MAC
	}{{
		name: "success",
		addr: testAddr,
		want: wantMAC,
	}, {
		name: "skipping_invalid_mac",
		addr: addr2,
		want: wantMAC2,
	}, {
		name: "not_found",
		addr: addr2.Next(),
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

// newTestMACDB creates a new MAC cache for testing.  If conf or any of its
// fields are nil, default values are used.
func newTestMACDB(tb testing.TB, conf *macdb.CacheConfig) (c *macdb.Cache) {
	tb.Helper()

	conf = cmp.Or(conf, &macdb.CacheConfig{})
	conf.ARP = cmp.Or[arp.Interface](conf.ARP, arp.NewStatic(&arp.StaticConfig{}))
	conf.Logger = cmp.Or(conf.Logger, testLogger)

	return macdb.NewCache(conf)
}
