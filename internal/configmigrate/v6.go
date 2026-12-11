package configmigrate

import (
	"context"
	"fmt"

	"github.com/AdguardTeam/golibs/errors"
)

// migrateTo6 migrates the configuration from version 5 to version 6.  It adds
// the rdns object to the client_discovery object with enabled set to false:
//
// # Before:
//
//	schema_version: 5
//	client_discovery:
//	    # …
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
	)

	if raw, ok := conf[keyDiscovery]; !ok || raw == nil {
		conf[SchemaVersionKey] = target

		return nil
	}

	discovery, err := fieldVal[yObj](conf, keyDiscovery)
	if err != nil {
		return err
	}

	if _, ok := discovery[keyRDNS]; ok {
		return fmt.Errorf("%s: %s: %w", keyDiscovery, keyRDNS, errors.ErrUnexpectedValue)
	}

	discovery[keyRDNS] = yObj{"enabled": false}
	conf[SchemaVersionKey] = target

	return nil
}
