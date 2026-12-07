package cmd

import (
	"github.com/AdguardTeam/golibs/timeutil"
	"github.com/AdguardTeam/golibs/validate"
)

// clientDiscoveryConfig is the configuration for client discovery.
type clientDiscoveryConfig struct {
	ARP *arpConfig `yaml:"arp"`
}

// type check
var _ validate.Interface = (*clientDiscoveryConfig)(nil)

// Validate implements the [validate.Interface] interface for
// *clientDiscoveryConfig.
func (c *clientDiscoveryConfig) Validate() (err error) {
	if c == nil {
		return nil
	}

	return c.ARP.Validate()
}

// arpConfig is the configuration for ARP-based client discovery.
type arpConfig struct {
	Enabled         bool              `yaml:"enabled"`
	RefreshInterval timeutil.Duration `yaml:"refresh_interval"`
}

// type check
var _ validate.Interface = (*arpConfig)(nil)

// Validate implements the [validate.Interface] interface for *arpConfig.
func (a *arpConfig) Validate() (err error) {
	if a == nil {
		return nil
	}

	if !a.Enabled {
		return nil
	}

	err = validate.Positive("refresh_interval", a.RefreshInterval)
	if err != nil {
		// Don't wrap the error, because it is informative enough as is.
		return err
	}

	return nil
}
