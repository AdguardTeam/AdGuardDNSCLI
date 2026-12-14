package agdcnet

import (
	"context"
	"net/netip"
	"time"
)

// PTR is a reverse DNS lookup result.
type PTR struct {
	// Hostname is the FQDN part of the PTR record.  It must be a valid FQDN.
	Hostname string

	// TTL is a time-to-live value for PTR record.  It must not be negative.
	TTL time.Duration
}

// RDNSResolver describes the entity that resolves reverse DNS queries.
type RDNSResolver interface {
	// LookupPTR performs rDNS query for given addr and returns result PTR.  It
	// must be safe for concurrent use.  Returned PTRs must not be modified.
	// All ptrs elements must not be nil.
	LookupPTR(ctx context.Context, addr netip.Addr) (ptrs []*PTR, err error)
}
