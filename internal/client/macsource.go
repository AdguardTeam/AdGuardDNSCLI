package client

import (
	"context"
	"net/netip"

	"github.com/AdguardTeam/AdGuardDNSCLI/internal/agdcnet"
)

// MACSource is an interface for retrieving clients' MAC addresses by their
// IP address.
type MACSource interface {
	// MAC returns the MAC address associated with the given IP address.  addr
	// must be valid and must not be mapped.  Empty MAC addresses indicate that
	// no MAC address could be determined for the given IP address.  Any
	// implementation must be safe for concurrent use.
	MAC(ctx context.Context, addr netip.Addr) (mac agdcnet.MAC)
}

// EmptyMACSource is an implementation of [MACSource] that does nothing.
type EmptyMACSource struct{}

// type check
var _ MACSource = EmptyMACSource{}

// MAC implements the [MACSource] interface for EmptyMACSource.  It always
// returns an empty MAC address.
func (EmptyMACSource) MAC(_ context.Context, _ netip.Addr) (mac agdcnet.MAC) {
	return agdcnet.MAC{}
}
