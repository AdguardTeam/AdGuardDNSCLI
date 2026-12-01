package client_test

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/AdguardTeam/AdGuardDNSCLI/internal/agdcnet"
	"github.com/AdguardTeam/AdGuardDNSCLI/internal/client"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/golibs/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testTTL is a test time to live of entities.
const testTTL = 300

// testRDNSResolver is a mock implementation of [agdcnet.RDNSResolver].
type testRDNSResolver struct {
	onLookupPTR func(ctx context.Context, addr netip.Addr) (p []*agdcnet.PTR, err error)
}

// type check
var _ agdcnet.RDNSResolver = (*testRDNSResolver)(nil)

// LookupPTR implements the [agdcnet.RDNSResolver] for *testRDNSResolver.
func (t *testRDNSResolver) LookupPTR(
	ctx context.Context,
	addr netip.Addr,
) (p []*agdcnet.PTR, err error) {
	return t.onLookupPTR(ctx, addr)
}

func TestRDNSIDSource_Identify_duplicates(t *testing.T) {
	t.Parallel()

	now := time.Now()
	clock, _ := newTestClock(t, &now)

	r := &testRDNSResolver{
		onLookupPTR: func(ctx context.Context, addr netip.Addr) (p []*agdcnet.PTR, err error) {
			return []*agdcnet.PTR{{
				Hostname: "foo.bar.",
				TTL:      testTTL,
			}}, nil
		},
	}

	src := client.NewRDNSIDSource(&client.RDNSIDSourceConfig{
		RDNSResolver: r,
		Clock:        clock,
	})

	ctx := testutil.ContextWithTimeout(t, testTimeout)
	ctx = slogutil.ContextWithLogger(ctx, testLogger)

	require.True(t, t.Run("initial_identify", func(t *testing.T) {
		id, err := src.Identify(ctx, testIPv4)
		require.NoError(t, err)

		wantID := &client.ValidHumanID{
			Until: now.Add(testTTL),
			ID:    "foo-bar",
		}
		assert.Equal(t, wantID, id)
	}))

	require.True(t, t.Run("duplicate", func(t *testing.T) {
		const wantErrMsg = `identifying 192.0.2.2: parsing ptr: at index 0: ` +
			`human id "foo-bar": duplicated value`

		id, err := src.Identify(ctx, testIPv4.Next())
		testutil.AssertErrorMsg(t, wantErrMsg, err)
		assert.Nil(t, id)
	}))

	require.True(t, t.Run("expired_lease", func(t *testing.T) {
		now = now.Add(time.Second)

		id, err := src.Identify(ctx, testIPv4.Next())
		require.NoError(t, err)

		wantID := &client.ValidHumanID{
			Until: now.Add(testTTL),
			ID:    "foo-bar",
		}
		assert.Equal(t, wantID, id)
	}))
}
