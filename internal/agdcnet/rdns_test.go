package agdcnet_test

import (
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

// testIPv4 is a test IPv4 address.
var testIPv4 = netip.MustParseAddr("192.0.2.1")

// TODO(m.kazantsev):  Consider creating DNS server only once before the
// testcases.
func TestDefaultRDNSResolver_LookupPTR(t *testing.T) {
	t.Parallel()

	reverseIPv4, reverseErr := dns.ReverseAddr(testIPv4.String())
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
		answ: []dns.RR{
			&dns.MX{
				Hdr: mxHeader,
				Mx:  "bar.",
			},
			&dns.PTR{
				Hdr: ptrHeader1,
				Ptr: "bar.foo.",
			},
			&dns.PTR{
				Hdr: ptrHeader2,
				Ptr: "longer.ttl.",
			},
		},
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

			r := newTestRDNSResolver(t, clock, addr)

			ctx := testutil.ContextWithTimeout(t, testTimeout)
			ctx = slogutil.ContextWithLogger(ctx, testLogger)

			p, err := r.LookupPTR(ctx, testIPv4)
			require.NoError(t, err)
			assert.Equal(t, tc.want, p)

			// Obtain the same record from cache with its remaining TTL.
			now = now.Add(time.Second)
			want := tc.want

			for i := 0; i < len(want); i++ {
				want[i].TTL -= time.Second
			}

			p, err = r.LookupPTR(ctx, testIPv4)
			require.NoError(t, err)
			assert.Equal(t, want, p)
		})
	}
}

func TestDefaultRDNSResolver_LookupPTR_errors(t *testing.T) {
	t.Parallel()

	const codeRefused = dns.RcodeRefused

	testCases := []struct {
		addr       netip.Addr
		name       string
		wantErrMsg string
		rcode      int
	}{{
		name: "err_bad_rcode",
		addr: testIPv4,
		wantErrMsg: "response code: not equal to expected value: got " +
			strconv.Itoa(codeRefused) + ", want 0",
		rcode: codeRefused,
	}, {
		name:       "err_no_valid_resp",
		addr:       testIPv4,
		wantErrMsg: "ptr responses for " + testIPv4.String() + ": no value",
		rcode:      dns.RcodeSuccess,
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			addr := runTestDNSServer(t, nil, tc.rcode)

			r := newTestRDNSResolver(t, timeutil.SystemClock{}, addr)

			ctx := testutil.ContextWithTimeout(t, testTimeout)
			ctx = slogutil.ContextWithLogger(ctx, testLogger)

			p, err := r.LookupPTR(ctx, tc.addr)
			testutil.AssertErrorMsg(t, tc.wantErrMsg, err)
			assert.Empty(t, p)

			p, err = r.LookupPTR(ctx, tc.addr)
			require.ErrorIs(t, err, errors.ErrNoValue)
			assert.Empty(t, p)
		})
	}
}

// runTestDNSServer is a helper that runs a DNS server that serves requests with
// given data using the TCP protocol.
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

// newTestRDNSResolver creates a new upstream and a new *agdcnet.RDNSResolver for
// tests.
func newTestRDNSResolver(
	tb testing.TB,
	clock timeutil.Clock,
	addr net.Addr,
) (r *agdcnet.DefaultRDNSResolver) {
	tb.Helper()

	upstrm, err := upstream.NewUpstreamResolver("tcp://"+addr.String(), nil)
	require.NoError(tb, err)

	upstreamConf := &proxy.UpstreamConfig{
		Upstreams: []upstream.Upstream{upstrm},
	}

	return agdcnet.NewDefaultRDNSResolver(&agdcnet.RDNSResolverConfig{
		Clock:          clock,
		UpstreamConfig: upstreamConf,
	})
}
