package client_test

import (
	"cmp"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdguardTeam/AdGuardDNSCLI/internal/agdcnet"
	"github.com/AdguardTeam/AdGuardDNSCLI/internal/client"
	"github.com/AdguardTeam/dnsproxy/dnsproxytest"
	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/netutil"
	"github.com/AdguardTeam/golibs/testutil"
	"github.com/AdguardTeam/golibs/testutil/servicetest"
	"github.com/AdguardTeam/golibs/timeutil"
	"github.com/c2h5oh/datasize"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testUpstreamURL is a common upstream URL for tests.
const testUpstreamURL = "https://dns.example/dns-query"

const (
	// testTLD is a common TLD for domains in tests.
	testTLD = "example"

	// testDomainCommon is a common question domain for tests.
	testDomainCommon = "question." + testTLD

	// testDomainSub is a common subdomain of testQuestionDomain for tests.
	testDomainSub = "www." + testDomainCommon

	// testDomainOther is another common question domain for tests.
	testDomainOther = "other." + testTLD

	// testDomainUnmatched is a common unmatched question domain for tests.
	testDomainUnmatched = "unmatched.test"
)

// testAutodeviceUpstreamConfig is a common autodevice upstream configuration
// for tests.
var testAutodeviceUpstreamConfig = &client.AutodeviceUpstreamConfig{
	UpstreamTemplate: errors.Must(url.Parse(testUpstreamURL)),
	DeviceType:       errors.Must(client.NewDeviceType("mac")),
	ProfileID:        errors.Must(client.NewProfileID("abcdefgh")),
}

// testAutodeviceClientConfig is a common autodevice client configuration for
// tests.
var testAutodeviceClientConfig = client.AutodeviceClientConfig{
	"": testAutodeviceUpstreamConfig,
}

func TestDefaultStorage_Get_static(t *testing.T) {
	t.Parallel()

	const (
		upstreamURLAnother = "tls://dns.example/dns-query"
		upstreamURLDomain  = "quic://dns.example"
	)

	addr1Cli1 := netip.MustParseAddr("192.0.2.0")
	pref1Cli1 := netip.PrefixFrom(addr1Cli1, 31)

	addr2Cli1 := netip.MustParseAddr("192.0.2.4")
	pref2Cli1 := netip.PrefixFrom(addr2Cli1, 30)

	addr1Cli2 := netip.MustParseAddr("198.51.100.0")
	pref1Cli2 := netip.PrefixFrom(addr1Cli2, 32)

	addrAbsent := addr1Cli2.Next()

	custUpsConf1 := newTestStaticClientConf(t, testUpstreamURL)
	cli1 := client.NewStaticClient(custUpsConf1)

	custUpsConf2 := newTestStaticClientConf(t, upstreamURLAnother)
	cli2 := client.NewStaticClient(custUpsConf2)

	custUpsConf3 := newTestStaticClientConf(t, upstreamURLDomain)
	cli3 := client.NewStaticClient(custUpsConf3)

	testCases := []struct {
		static   map[netip.Prefix]client.StaticClientConfig
		name     string
		searches []testSearch
	}{{
		name:   "empty",
		static: nil,
		searches: []testSearch{{
			addr:   addrAbsent,
			domain: testDomainCommon,
			want:   nil,
		}, {
			addr:   addr2Cli1.Prev(),
			domain: testDomainCommon,
			want:   nil,
		}},
	}, {
		name: "single",
		static: map[netip.Prefix]client.StaticClientConfig{
			pref1Cli1: {
				"":               cli1,
				"example":        cli2,
				testDomainCommon: cli3,
			},
			pref2Cli1: {"": cli1},
		},
		searches: []testSearch{{
			addr:   addr1Cli1,
			domain: testDomainCommon,
			want:   custUpsConf3,
		}, {
			addr:   addr1Cli1,
			domain: testDomainSub,
			want:   custUpsConf3,
		}, {
			addr:   addr1Cli1,
			domain: testDomainOther,
			want:   custUpsConf2,
		}, {
			addr:   addr1Cli1,
			domain: testDomainUnmatched,
			want:   custUpsConf1,
		}, {
			addr:   addr2Cli1,
			domain: testDomainCommon,
			want:   custUpsConf1,
		}, {
			addr:   addr1Cli2.Next(),
			domain: testDomainCommon,
			want:   nil,
		}, {
			addr:   addrAbsent,
			domain: testDomainCommon,
			want:   nil,
		}},
	}, {
		name: "multiple",
		static: map[netip.Prefix]client.StaticClientConfig{
			pref1Cli1: {
				"":               cli1,
				testDomainCommon: cli3,
			},
			pref2Cli1: {"": cli1},
			pref1Cli2: {"": cli2},
		},
		searches: []testSearch{{
			addr:   addr1Cli1,
			domain: testDomainCommon,
			want:   custUpsConf3,
		}, {
			addr:   addr1Cli1,
			domain: testDomainSub,
			want:   custUpsConf3,
		}, {
			addr:   addr2Cli1,
			domain: testDomainCommon,
			want:   custUpsConf1,
		}, {
			addr:   addr1Cli2,
			domain: testDomainCommon,
			want:   custUpsConf2,
		}, {
			addr:   addrAbsent,
			domain: testDomainCommon,
			want:   nil,
		}},
	}}

	for _, tc := range testCases {
		cs := newTestDefaultStorage(t, &client.DefaultStorageConfig{
			Static: tc.static,
		})

		// Shutdown closes upstreams, which are shared among subtests, so run it
		// in the end of the main test.
		servicetest.RequireRun(t, cs, testTimeout)

		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			runSearchesTests(t, cs, tc.searches)
		})
	}
}

func TestDefaultStorage_Get_discoveredHostname(t *testing.T) {
	t.Parallel()

	const hostname = "test.example"

	addr := netip.MustParseAddr("192.0.2.1")
	matchingPTR := &agdcnet.PTR{Hostname: "TEST.Example."}
	otherPTR := &agdcnet.PTR{Hostname: "sub.test.example."}

	hostnameUps := newTestStaticClientConf(t, "192.0.2.53")
	ipUps := newTestStaticClientConf(t, "192.0.2.54")

	discoveredHostnames := map[string]client.StaticClientConfig{
		hostname: {
			testDomainCommon: client.NewStaticClient(hostnameUps),
		},
	}

	pref := netip.PrefixFrom(addr, 31)
	staticConf := map[netip.Prefix]client.StaticClientConfig{
		pref: {
			testDomainCommon: client.NewStaticClient(ipUps),
		},
	}

	testCases := []struct {
		wantUps    *proxy.CustomUpstreamConfig
		name       string
		staticConf map[netip.Prefix]client.StaticClientConfig
		ptrs       []*agdcnet.PTR
		wantFound  bool
	}{{
		wantUps:    hostnameUps,
		name:       "first_matches",
		staticConf: nil,
		ptrs:       []*agdcnet.PTR{matchingPTR},
		wantFound:  true,
	}, {
		wantUps:    hostnameUps,
		name:       "last_matches",
		staticConf: nil,
		ptrs:       []*agdcnet.PTR{otherPTR, matchingPTR},
		wantFound:  true,
	}, {
		wantUps:    nil,
		name:       "no_matches",
		staticConf: nil,
		ptrs:       []*agdcnet.PTR{otherPTR},
		wantFound:  false,
	}, {
		wantUps:    nil,
		name:       "no_ptr",
		staticConf: nil,
		ptrs:       nil,
		wantFound:  false,
	}, {
		wantUps:    ipUps,
		name:       "ip_priority",
		staticConf: staticConf,
		ptrs:       []*agdcnet.PTR{matchingPTR},
		wantFound:  true,
	}}

	for _, tc := range testCases {
		onLookupPTR := func(_ context.Context, _ netip.Addr) (ptrs []*agdcnet.PTR, err error) {
			return tc.ptrs, nil
		}
		resolver := &testRDNSResolver{
			onLookupPTR: onLookupPTR,
		}

		cs := client.NewDefaultStorage(&client.DefaultStorageConfig{
			Logger:              testLogger,
			Clock:               timeutil.SystemClock{},
			UpstreamConstructor: client.DefaultUpstreamConstructor{},
			RDNSResolver:        resolver,
			DiscoveredHostnames: discoveredHostnames,
			Static:              tc.staticConf,
		})

		// Shutdown closes upstreams, which are shared among subtests, so run it
		// in the end of the main test.
		servicetest.RequireRun(t, cs, testTimeout)

		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := testutil.ContextWithTimeout(t, testTimeout)
			got, ok := cs.Get(ctx, addr, testDomainCommon)

			if !tc.wantFound {
				assert.False(t, ok)
				assert.Nil(t, got)

				return
			}

			require.True(t, ok)
			require.NotNil(t, got)

			assert.Equal(t, tc.wantUps, got.Upstreams())
		})
	}
}

func TestDefaultStorage_Get_discoveredMAC(t *testing.T) {
	t.Parallel()

	const (
		upstreamURLIPDomain = "https://dns1.example/dns-query"
		upstreamURLAnother  = "tls://dns2.example/dns-query"
		upstreamURLDomain   = "quic://dns2.example"
		upstreamURLExample  = "https://dns3.example/dns-query"
	)

	mac := errors.Must(agdcnet.NewMACFromHardwareAddr(
		net.HardwareAddr{0x00, 0x01, 0x02, 0x03, 0x04, 0x05},
	))

	addr := netip.MustParseAddr("192.0.2.1")
	pref := netip.PrefixFrom(addr, 24)

	addrOther := addr.Next()
	require.True(t, pref.Contains(addrOther))

	custUpsConfDefault := newTestStaticClientConf(t, testUpstreamURL)
	custUpsConfIPDomain := newTestStaticClientConf(t, upstreamURLIPDomain)
	custUpsConfMAC := newTestStaticClientConf(t, upstreamURLAnother)
	custUpsConfMACExample := newTestStaticClientConf(t, upstreamURLExample)
	custUpsConfMACDomain := newTestStaticClientConf(t, upstreamURLDomain)

	static := map[netip.Prefix]client.StaticClientConfig{
		pref: {
			"":               client.NewStaticClient(custUpsConfDefault),
			testDomainCommon: client.NewStaticClient(custUpsConfIPDomain),
		},
	}

	discoveredMAC := map[agdcnet.MAC]client.StaticClientConfig{
		mac: {
			"":               client.NewStaticClient(custUpsConfMAC),
			"example":        client.NewStaticClient(custUpsConfMACExample),
			testDomainCommon: client.NewStaticClient(custUpsConfMACDomain),
		},
	}

	var calls atomic.Int32
	src := &testMACSource{
		onMAC: func(_ context.Context, a netip.Addr) (m agdcnet.MAC) {
			calls.Add(1)

			if a == addr {
				return mac
			}

			return agdcnet.MAC{}
		},
	}

	cs := newTestDefaultStorage(t, &client.DefaultStorageConfig{
		Static:        static,
		DiscoveredMAC: discoveredMAC,
		MACSource:     src,
	})
	servicetest.RequireRun(t, cs, testTimeout)

	require.True(t, t.Run("resolve_once", func(t *testing.T) {
		calls.Store(0)

		ctx := testutil.ContextWithTimeout(t, testTimeout)
		c, ok := cs.Get(ctx, addr, testDomainCommon)
		require.True(t, ok)
		assert.Equal(t, custUpsConfMACDomain, c.Upstreams())
		require.Equal(t, int32(1), calls.Load())
	}))

	runSearchesTests(t, cs, []testSearch{{
		addr:   addr,
		domain: testDomainCommon,
		want:   custUpsConfMACDomain,
	}, {
		addr:   addr,
		domain: testDomainSub,
		want:   custUpsConfMACDomain,
	}, {
		addr:   addr,
		domain: testDomainOther,
		want:   custUpsConfMACExample,
	}, {
		addr:   addr,
		domain: testDomainUnmatched,
		want:   custUpsConfMAC,
	}, {
		addr:   addrOther,
		domain: testDomainCommon,
		want:   custUpsConfIPDomain,
	}, {
		addr:   addrOther,
		domain: testDomainUnmatched,
		want:   custUpsConfDefault,
	}})
}

func TestDefaultStorage_Get_autodevice(t *testing.T) {
	t.Parallel()

	addrSpecific := testIPv4
	prefSpecific := netip.PrefixFrom(addrSpecific, addrSpecific.BitLen())

	addrDefault := netip.MustParseAddr("198.51.100.7")

	source := &testHumanIDSource{
		onIdentify: func(_ context.Context, addr netip.Addr) (id *client.ValidHumanID, err error) {
			idStr := hex.EncodeToString(addr.AsSlice())

			return &client.ValidHumanID{
				ID:    client.HumanID(idStr),
				Until: time.Now().Add(testValidUntilIvl),
			}, nil
		},
	}

	idSpecific := errors.Must(source.Identify(t.Context(), addrSpecific)).ID
	idDefault := errors.Must(source.Identify(t.Context(), addrDefault)).ID

	upsCons := newComparableUpstreamConstructor()

	upsConf := testAutodeviceUpstreamConfig

	extIDSpecific := fmt.Sprintf("%s-%s-%s", upsConf.DeviceType, upsConf.ProfileID, idSpecific)
	upsURLSpecific := upsConf.UpstreamTemplate.JoinPath(extIDSpecific).String()
	upsConfSpecific := &proxy.UpstreamConfig{
		Upstreams: []upstream.Upstream{
			errors.Must(upsCons.AddressToUpstream(upsURLSpecific, upsConf.Options)),
		},
	}
	custConfSpecific := proxy.NewCustomUpstreamConfig(upsConfSpecific, false, 0, false)

	extIDDefault := fmt.Sprintf("%s-%s-%s", upsConf.DeviceType, upsConf.ProfileID, idDefault)
	upsURLDefault := upsConf.UpstreamTemplate.JoinPath(extIDDefault).String()
	upsConfDefault := &proxy.UpstreamConfig{
		Upstreams: []upstream.Upstream{
			errors.Must(upsCons.AddressToUpstream(upsURLDefault, upsConf.Options)),
		},
	}
	custConfDefault := proxy.NewCustomUpstreamConfig(upsConfDefault, false, 0, false)

	testCases := []struct {
		autodevice map[netip.Prefix]client.AutodeviceClientConfig
		name       string
		searches   []testSearch
	}{{
		name: "general_only",
		autodevice: map[netip.Prefix]client.AutodeviceClientConfig{
			{}: testAutodeviceClientConfig,
		},
		searches: []testSearch{{
			addr:   addrDefault,
			domain: testDomainCommon,
			want:   custConfDefault,
		}, {
			addr:   addrSpecific,
			domain: testDomainCommon,
			want:   custConfSpecific,
		}},
	}, {
		name: "both",
		autodevice: map[netip.Prefix]client.AutodeviceClientConfig{
			prefSpecific: testAutodeviceClientConfig,
			{}:           testAutodeviceClientConfig,
		},
		searches: []testSearch{{
			addr:   addrSpecific,
			domain: testDomainCommon,
			want:   custConfSpecific,
		}, {
			addr:   addrDefault,
			domain: testDomainCommon,
			want:   custConfDefault,
		}},
	}, {
		name: "specific_only",
		autodevice: map[netip.Prefix]client.AutodeviceClientConfig{
			prefSpecific: testAutodeviceClientConfig,
		},
		searches: []testSearch{{
			addr:   addrDefault,
			domain: testDomainCommon,
			want:   nil,
		}, {
			addr:   addrSpecific,
			domain: testDomainCommon,
			want:   custConfSpecific,
		}},
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cs := newTestDefaultStorage(t, &client.DefaultStorageConfig{
				HumanIDSource:       source,
				UpstreamConstructor: upsCons,
				Autodevice:          tc.autodevice,
				// Never cleanup in this test.
				CleanupIvl: 10 * testTimeout,
			})
			servicetest.RequireRun(t, cs, testTimeout)

			runSearchesTests(t, cs, tc.searches)
		})
	}
}

func TestDefaultStorage_Get_autodeviceCache(t *testing.T) {
	t.Parallel()

	now := time.Now()
	clock, afterCh := newTestClock(t, &now)

	source := &testHumanIDSource{
		onIdentify: func(_ context.Context, addr netip.Addr) (id *client.ValidHumanID, err error) {
			return &client.ValidHumanID{
				ID:    client.HumanID(hex.EncodeToString(addr.AsSlice())),
				Until: now.Add(testValidUntilIvl),
			}, nil
		},
	}
	cs := newTestDefaultStorage(t, &client.DefaultStorageConfig{
		Clock:         clock,
		HumanIDSource: source,
		Autodevice: map[netip.Prefix]client.AutodeviceClientConfig{
			{}: testAutodeviceClientConfig,
		},
		CleanupIvl: testValidUntilIvl / 2,
	})
	servicetest.RequireRun(t, cs, testTimeout)

	var first client.Client
	var ok bool

	require.True(t, t.Run("first", func(t *testing.T) {
		ctx := testutil.ContextWithTimeout(t, testTimeout)

		first, ok = cs.Get(ctx, testIPv4, testDomainCommon)
		require.True(t, ok)

		assert.NotNil(t, first)
	}))

	require.True(t, t.Run("cache", func(t *testing.T) {
		ctx := testutil.ContextWithTimeout(t, testTimeout)

		var cached client.Client
		cached, ok = cs.Get(ctx, testIPv4, testDomainCommon)
		require.True(t, ok)

		assert.Same(t, first, cached)
	}))

	var refreshed client.Client

	now = now.Add(testValidUntilIvl + 1*time.Second)
	testutil.RequireSend(t, afterCh, now, testTimeout)

	require.True(t, t.Run("expire", func(t *testing.T) {
		ctx := testutil.ContextWithTimeout(t, testTimeout)

		refreshed, ok = cs.Get(ctx, testIPv4, testDomainCommon)
		require.True(t, ok)

		assert.NotSame(t, first, refreshed)
	}))

	require.True(t, t.Run("cache_after_expire", func(t *testing.T) {
		ctx := testutil.ContextWithTimeout(t, testTimeout)

		var latest client.Client
		latest, ok = cs.Get(ctx, testIPv4, testDomainCommon)
		require.True(t, ok)

		assert.Same(t, refreshed, latest)
		assert.NotSame(t, first, refreshed)
	}))
}

func TestDefaultStorage_SetFinalizer(t *testing.T) {
	t.Parallel()

	const localTestTimeout = 5 * testTimeout

	now := time.Now()
	clock, afterCh := newTestClock(t, &now)

	source := &testHumanIDSource{
		onIdentify: func(_ context.Context, addr netip.Addr) (id *client.ValidHumanID, err error) {
			return &client.ValidHumanID{
				ID:    client.HumanID(hex.EncodeToString(addr.AsSlice())),
				Until: now.Add(testValidUntilIvl),
			}, nil
		},
	}

	closeCh := make(chan struct{})
	onAddrToUps := func(addr string, _ *upstream.Options) (up upstream.Upstream, err error) {
		return &dnsproxytest.Upstream{
			OnAddress: func() (addr string) { return "" },
			OnExchange: func(
				_ context.Context,
				_ *dns.Msg,
			) (resp *dns.Msg, err error) {
				return nil, nil
			},
			OnClose: func() (err error) {
				_, _ = testutil.RequireReceive(testutil.NewPanicT(t), closeCh, localTestTimeout)

				return nil
			},
		}, nil
	}
	upsCons := &testUpstreamConstructor{
		onAddressToUpstream: onAddrToUps,
	}

	storage := newTestDefaultStorage(t, &client.DefaultStorageConfig{
		Clock:               clock,
		HumanIDSource:       source,
		UpstreamConstructor: upsCons,
		Autodevice: map[netip.Prefix]client.AutodeviceClientConfig{
			{}: testAutodeviceClientConfig,
		},
		CleanupIvl: testValidUntilIvl / 2,
	})
	servicetest.RequireRun(t, storage, testTimeout)

	const clientsCount = 10

	require.True(t, t.Run("create_clients", func(t *testing.T) {
		addr := testIPv4

		for range clientsCount {
			client, ok := storage.Get(t.Context(), addr, testDomainCommon)
			require.True(t, ok)

			assert.NotNil(t, client)

			addr = addr.Next()
		}
	}))

	require.True(t, t.Run("cleanup_clients", func(t *testing.T) {
		now = now.Add(testValidUntilIvl + 1*time.Second)
		testutil.RequireSend(t, afterCh, now, testTimeout)

		for range clientsCount {
			require.EventuallyWithT(t, func(ct *assert.CollectT) {
				runtime.GC()

				testutil.RequireSend(ct, afterCh, now, localTestTimeout)
			}, localTestTimeout, testTimeout/5)
		}
	}))
}

// testSearch is a case of searching through a particular clients set.
type testSearch struct {
	want   *proxy.CustomUpstreamConfig
	addr   netip.Addr
	domain string
}

// runSearchesTests runs tests on a particular clients set, stored in searches.
// t and cs must not be nil.
func runSearchesTests(t *testing.T, cs client.Storage, searches []testSearch) {
	t.Helper()

	for _, sc := range searches {
		testName := fmt.Sprintf("%s_%s", sc.addr, sc.domain)

		t.Run(testName, func(t *testing.T) {
			t.Parallel()

			ctx := testutil.ContextWithTimeout(t, testTimeout)
			c, ok := cs.Get(ctx, sc.addr, sc.domain)
			require.Equal(t, sc.want != nil, ok)

			if sc.want == nil {
				return
			}

			require.NotNil(t, c)

			assert.Equal(t, sc.want, c.Upstreams())
		})
	}
}

// newTestStaticClientConf creates a new static client upstream configuration
// for tests.
func newTestStaticClientConf(tb testing.TB, upstreamURL string) (conf *proxy.CustomUpstreamConfig) {
	tb.Helper()

	upsConf, err := proxy.ParseUpstreamsConfig([]string{upstreamURL}, nil)
	require.NoError(tb, err)

	conf = proxy.NewCustomUpstreamConfig(upsConf, false, 0, false)

	return conf
}

// newTestDefaultStorage creates a new [client.DefaultStorage] instance for
// tests.  If conf or any of its required fields are nil, default values are
// used.
func newTestDefaultStorage(tb testing.TB, conf *client.DefaultStorageConfig) (cs client.Storage) {
	tb.Helper()

	conf = cmp.Or(conf, &client.DefaultStorageConfig{})
	conf.Clock = cmp.Or[timeutil.ClockAfter](conf.Clock, timeutil.SystemClock{})
	conf.Logger = cmp.Or(conf.Logger, testLogger)
	conf.MACSource = cmp.Or[client.MACSource](conf.MACSource, client.EmptyMACSource{})
	conf.RDNSResolver = cmp.Or[agdcnet.RDNSResolver](
		conf.RDNSResolver,
		agdcnet.EmptyRDNSResolver{},
	)
	conf.UpstreamConstructor = cmp.Or[client.UpstreamConstructor](
		conf.UpstreamConstructor,
		client.DefaultUpstreamConstructor{},
	)
	conf.HumanIDSource = cmp.Or[client.HumanIDSource](
		conf.HumanIDSource,
		client.EmptyHumanIDSource{},
	)

	if conf.Autodevice != nil {
		conf.Identifiable = cmp.Or[netutil.SubnetSet](
			conf.Identifiable,
			netutil.SubnetSetFunc(client.IsIdentifiable),
		)
		conf.CleanupIvl = cmp.Or(conf.CleanupIvl, testTimeout)
	}

	if conf.CacheEnabled {
		conf.CacheSize = cmp.Or(conf.CacheSize, 128*datasize.MB)
	}

	cs = client.NewDefaultStorage(conf)

	return cs
}
