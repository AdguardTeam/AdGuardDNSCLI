package configmigrate

import (
	"context"
	"fmt"
	"time"

	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/timeutil"
)

// migrateTo6 migrates the configuration from version 5 to version 6.  If the
// client_discovery object is missing or null, it creates it with arp enabled
// set to true, arp refresh_interval set to 1m, and rdns enabled set to false.
// It returns an error if rdns is already present.  If the client_discovery
// object exists, it preserves its existing fields, adds rdns with enabled set
// to false, and adds arp with default settings when arp is missing or null:
//
// # Before:
//
//	client_discovery:
//	    # …
//	schema_version: 5
//
// # After:
//
//	client_discovery:
//	    # …
//	    rdns:
//	        enabled: false
//	schema_version: 6
func (m *Migrator) migrateTo6(_ context.Context, conf yObj) (err error) {
	const (
		target       SchemaVersion = 6
		keyDiscovery               = "client_discovery"
		keyARP                     = "arp"
		keyRDNS                    = "rdns"
		keyEnabled                 = "enabled"
	)

	defaultARPConf := yObj{
		keyEnabled:         true,
		"refresh_interval": timeutil.Duration(time.Minute).String(),
	}

	defaultRDNSConf := yObj{
		keyEnabled: false,
	}

	raw, ok := conf[keyDiscovery]
	if !ok || raw == nil {
		conf[keyDiscovery] = yObj{
			keyARP:  defaultARPConf,
			keyRDNS: defaultRDNSConf,
		}

		conf[SchemaVersionKey] = target

		return nil
	}

	discovery, err := fieldVal[yObj](conf, keyDiscovery)
	if err != nil {
		return err
	}

	raw, ok = discovery[keyRDNS]
	if ok && raw != nil {
		return fmt.Errorf("%s: %s: %w", keyDiscovery, keyRDNS, errors.ErrUnexpectedValue)
	}

	raw, ok = discovery[keyARP]
	if !ok || raw == nil {
		discovery[keyARP] = defaultARPConf
	}

	discovery[keyRDNS] = defaultRDNSConf

	conf[SchemaVersionKey] = target

	return nil
}
