package configmigrate

import (
	"context"
	"fmt"

	"github.com/AdguardTeam/golibs/errors"
)

// migrateTo6 migrates the configuration from version 5 to version 6.  It
// ensures that the client_discovery object does not contain the rdns section
// and sets it.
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
		keyRDNS                    = "rdns"
		keyEnabled                 = "enabled"
	)

	defaultRDNSConf := yObj{
		keyEnabled: false,
	}

	discovery, err := fieldVal[yObj](conf, keyDiscovery)
	if err != nil {
		return err
	}

	raw, ok := discovery[keyRDNS]
	if ok && raw != nil {
		return fmt.Errorf("%s: %s: %w", keyDiscovery, keyRDNS, errors.ErrUnexpectedValue)
	}

	discovery[keyRDNS] = defaultRDNSConf

	conf[SchemaVersionKey] = target

	return nil
}
