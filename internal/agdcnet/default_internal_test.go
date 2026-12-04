package agdcnet

import (
	"net"
	"testing"
	"time"

	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/AdguardTeam/golibs/netutil"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCalculateBadRCodeTTL(t *testing.T) {
	t.Parallel()

	const (
		ttlMin = 15
		ttlMax = 60
	)

	soa := &dns.SOA{
		Hdr: dns.RR_Header{
			Rrtype: dns.TypeSOA,
			Ttl:    ttlMax,
		},
	}

	ns := &dns.NS{
		Hdr: dns.RR_Header{
			Rrtype: dns.TypeNS,
			Ttl:    ttlMax,
		},
	}

	nxdomain := newTestMsg(t, dns.RcodeNameError, soa)
	nxdomain.Extra = []dns.RR{
		&dns.A{
			Hdr: dns.RR_Header{
				Rrtype: dns.TypeA,
				Ttl:    ttlMin,
			},
		},
		&dns.OPT{Hdr: dns.RR_Header{Rrtype: dns.TypeOPT}},
	}

	truncated := newTestMsg(t, dns.RcodeServerFailure, soa)
	truncated.Truncated = true

	testCases := []struct {
		msg     *dns.Msg
		name    string
		wantTTL int
	}{{
		msg:     nxdomain,
		name:    "nxdomain_min_ttl",
		wantTTL: ttlMin,
	}, {
		msg:     newTestMsg(t, dns.RcodeNameError),
		name:    "nxdomain_without_soa",
		wantTTL: 0,
	}, {
		msg:     newTestMsg(t, dns.RcodeNameError, soa, ns),
		name:    "nxdomain_with_ns",
		wantTTL: 0,
	}, {
		msg:     newTestMsg(t, dns.RcodeRefused, ns),
		name:    "refused",
		wantTTL: 0,
	}, {
		msg:     newTestMsg(t, dns.RcodeServerFailure, soa),
		name:    "servfail_capped",
		wantTTL: proxy.ServFailMaxCacheTTL,
	}, {
		msg:     newTestMsg(t, dns.RcodeServerFailure),
		name:    "servfail_without_records",
		wantTTL: proxy.ServFailMaxCacheTTL,
	}, {
		msg:     truncated,
		name:    "truncated",
		wantTTL: 0,
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ttl := calculateBadRCodeTTL(tc.msg)
			assert.Equal(t, time.Duration(tc.wantTTL)*time.Second, ttl)
		})
	}
}

// newTestMsg is a test helper that returns a DNS message with a given rcode and
// a given RR slice in the NS section.
func newTestMsg(tb testing.TB, rcode int, rr ...dns.RR) (msg *dns.Msg) {
	tb.Helper()

	rAddr, err := netutil.IPToReversedAddr(net.ParseIP("192.0.2.1"))
	require.NoError(tb, err)

	msg = (&dns.Msg{}).SetQuestion(rAddr, dns.TypePTR)
	msg.Rcode = rcode
	msg.Ns = rr

	return msg
}
