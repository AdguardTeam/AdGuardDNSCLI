package cmd

import (
	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/timeutil"
	"github.com/AdguardTeam/golibs/validate"
)

// clientDiscoveryConfig is the configuration for client discovery.
type clientDiscoveryConfig struct {
	ARP  *arpConfig  `yaml:"arp"`
	RDNS *rdnsConfig `yaml:"rdns"`
}

// type check
var _ validate.Interface = (*clientDiscoveryConfig)(nil)

// Validate implements the [validate.Interface] interface for
// *clientDiscoveryConfig.
func (c *clientDiscoveryConfig) Validate() (err error) {
	if c == nil {
		return errors.ErrNoValue
	}

	var errs []error
	errs = validate.Append(errs, "arp", c.ARP)
	errs = validate.Append(errs, "rdns", c.RDNS)

	return errors.Join(errs...)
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
		return errors.ErrNoValue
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

// rdnsConfig is the configuration for rDNS-based client discovery.
type rdnsConfig struct {
	Enabled bool `yaml:"enabled"`
}

// type check
var _ validate.Interface = (*rdnsConfig)(nil)

// Validate implements the [validate.Interface] interface for *rdnsConfig.
func (r *rdnsConfig) Validate() (err error) {
	if r == nil {
		return errors.ErrNoValue
	}

	// TODO(f.setrakov): Add validation once there are fields to validate.
	return nil
}
