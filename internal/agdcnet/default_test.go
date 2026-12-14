package agdcnet_test

import (
	"cmp"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/AdguardTeam/AdGuardDNSCLI/internal/agdcnet"
	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/golibs/netutil"
	"github.com/AdguardTeam/golibs/testutil"
	"github.com/AdguardTeam/golibs/testutil/faketime"
	"github.com/AdguardTeam/golibs/timeutil"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// testTTL is a test PTR TTL in seconds.
	testTTL = 300

	// testTimeout is the common timeout for tests.
	testTimeout = 1 * time.Second
)

// testLogger is a discard logger for tests.
var testLogger = slogutil.NewDiscardLogger()

// testIPv4Str is a string version of test IPv4 address.
const testIPv4Str = "192.0.2.1"

// testIPv4 is a test IPv4 address.
var testIPv4 = netip.MustParseAddr(testIPv4Str)

// TODO(m.kazantsev):  Consider creating DNS server only once before the
// testcases.
func TestDefaultRDNSResolver_LookupPTR(t *testing.T) {
	t.Parallel()

	reverseIPv4, reverseErr := dns.ReverseAddr(testIPv4Str)
	require.NoError(t, reverseErr)

	ptrHeader1 := dns.RR_Header{
		Name:   reverseIPv4,
		Rrtype: dns.TypePTR,
		Class:  dns.ClassINET,
		Ttl:    testTTL,
	}

	ptrHeader2 := ptrHeader1
	ptrHeader2.Ttl += 100

	mxHeader := dns.RR_Header{
		Name:   reverseIPv4,
		Rrtype: dns.TypeMX,
		Class:  dns.ClassINET,
		Ttl:    testTTL,
	}

	testCases := []struct {
		name string
		answ []dns.RR
		want []*agdcnet.PTR
	}{{
		name: "success",
		answ: []dns.RR{&dns.PTR{
			Hdr: ptrHeader1,
			Ptr: "foo.bar.",
		}},
		want: []*agdcnet.PTR{{
			Hostname: "foo.bar.",
			TTL:      testTTL * time.Second,
		}},
	}, {
		name: "multiple_answers",
		answ: []dns.RR{&dns.MX{
			Hdr: mxHeader,
			Mx:  "bar.",
		}, &dns.PTR{
			Hdr: ptrHeader1,
			Ptr: "bar.foo.",
		}, &dns.PTR{
			Hdr: ptrHeader2,
			Ptr: "longer.ttl.",
		}},
		want: []*agdcnet.PTR{{
			Hostname: "bar.foo.",
			TTL:      testTTL * time.Second,
		}, {
			Hostname: "longer.ttl.",
			TTL:      testTTL * time.Second,
		}},
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			now := time.Now()
			clock := &faketime.Clock{OnNow: func() (n time.Time) { return now }}
			addr := runTestDNSServer(t, tc.answ, dns.RcodeSuccess)

			r := newTestRDNSResolver(t, &agdcnet.DefaultRDNSResolverConfig{
				UpstreamConfig: newTestUpstreamConfig(t, addr),
				Clock:          clock,
			})

			ctx := testutil.ContextWithTimeout(t, testTimeout)
			ctx = slogutil.ContextWithLogger(ctx, testLogger)

			ptrs, err := r.LookupPTR(ctx, testIPv4)
			require.NoError(t, err)

			assert.Equal(t, tc.want, ptrs)

			// Obtain the same record from cache with its remaining TTL.
			now = now.Add(time.Second)
			want := tc.want

			for _, p := range want {
				p.TTL -= time.Second
			}

			ptrs, err = r.LookupPTR(ctx, testIPv4)
			require.NoError(t, err)

			assert.Equal(t, want, ptrs)
		})
	}
}

func TestDefaultRDNSResolver_LookupPTR_errors(t *testing.T) {
	t.Parallel()

	rAddr, err := netutil.IPToReversedAddr(net.IP(testIPv4.AsSlice()))
	require.NoError(t, err)

	testCases := []struct {
		addr       netip.Addr
		name       string
		wantErrMsg string
		answ       []dns.RR
		rcode      int
	}{{
		name: "err_servfail",
		addr: testIPv4,
		wantErrMsg: "response code: not equal to expected value: got " +
			strconv.Itoa(dns.RcodeServerFailure) + ", want 0",
		answ: []dns.RR{&dns.NS{
			Hdr: dns.RR_Header{
				Name:   dns.Fqdn(rAddr),
				Rrtype: dns.TypeNS,
				Class:  dns.ClassINET,
				Ttl:    testTTL,
			},
			Ns: "test.example.",
		}},
		rcode: dns.RcodeServerFailure,
	}, {
		name:       "err_no_valid_resp",
		addr:       testIPv4,
		wantErrMsg: "ptr responses for " + testIPv4Str + ": no value",
		answ:       nil,
		rcode:      dns.RcodeSuccess,
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			addr := runTestDNSServer(t, tc.answ, tc.rcode)

			r := newTestRDNSResolver(t, &agdcnet.DefaultRDNSResolverConfig{
				UpstreamConfig: newTestUpstreamConfig(t, addr),
			})

			ctx := testutil.ContextWithTimeout(t, testTimeout)
			ctx = slogutil.ContextWithLogger(ctx, testLogger)

			ptrs, lookupErr := r.LookupPTR(ctx, tc.addr)
			testutil.AssertErrorMsg(t, tc.wantErrMsg, lookupErr)
			assert.Nil(t, ptrs)

			ptrs, lookupErr = r.LookupPTR(ctx, tc.addr)
			require.ErrorIs(t, lookupErr, errors.ErrNoValue)

			assert.Nil(t, ptrs)
		})
	}
}

// runTestDNSServer is a helper that runs a DNS server that serves requests with
// given data using the TCP protocol.
//
// TODO(f.setrakov): Consider moving to agdtest.
func runTestDNSServer(tb testing.TB, answ []dns.RR, rcode int) (addr net.Addr) {
	tb.Helper()

	ready := make(chan struct{})

	s := &dns.Server{
		Addr: netip.AddrPortFrom(netutil.IPv4Localhost(), 0).String(),
		Net:  "tcp",
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			pt := testutil.NewPanicT(tb)

			msg := &dns.Msg{}
			msg.SetReply(r)
			msg.Answer = slices.Clone(answ)
			msg.Rcode = rcode

			err := w.WriteMsg(msg)
			require.NoError(pt, err)
		}),
	}

	s.NotifyStartedFunc = func() {
		addr = s.Listener.Addr()
		close(ready)
	}

	go func() {
		pt := testutil.NewPanicT(tb)
		err := s.ListenAndServe()
		require.NoError(pt, err)
	}()

	testutil.CleanupAndRequireSuccess(tb, s.Shutdown)
	testutil.RequireReceive(tb, ready, testTimeout)

	return addr
}

// newTestUpstreamConfig is a helper that returns an upstream config set up to
// resolve requests using a DNS server on a given addr.
func newTestUpstreamConfig(tb testing.TB, addr net.Addr) (upsConf *proxy.UpstreamConfig) {
	tb.Helper()

	ups, err := upstream.NewUpstreamResolver("tcp://"+addr.String(), nil)
	require.NoError(tb, err)

	return &proxy.UpstreamConfig{
		Upstreams: []upstream.Upstream{ups},
	}
}

// newTestRDNSResolver is a helper that returns a properly initialized
// *agdcnet.DefaultRDNSResolver for tests.  conf must not be nil and must
// contain a valid upstream config.
//
// TODO(f.setrakov): Consider using some default upstream config.
func newTestRDNSResolver(
	tb testing.TB,
	conf *agdcnet.DefaultRDNSResolverConfig,
) (r *agdcnet.DefaultRDNSResolver) {
	tb.Helper()

	return agdcnet.NewDefaultRDNSResolver(&agdcnet.DefaultRDNSResolverConfig{
		Clock:          cmp.Or[timeutil.Clock](conf.Clock, timeutil.SystemClock{}),
		UpstreamConfig: conf.UpstreamConfig,
	})
}
