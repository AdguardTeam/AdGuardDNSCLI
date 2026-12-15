package configmigrate

import (
	"context"
	"fmt"

	"github.com/AdguardTeam/golibs/errors"
)

// migrateTo6 migrates the configuration from version 5 to version 6.  If the
// client_discovery object is present, it adds to it the rdns object with
// enabled set to false.  Otherwise, it only updates schema_version:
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
	const target SchemaVersion = 6
	const keyDiscovery = "client_discovery"

	raw, ok := conf[keyDiscovery]
	if !ok || raw == nil {
		conf[SchemaVersionKey] = target

		return nil
	}

	discovery, err := fieldVal[yObj](conf, keyDiscovery)
	if err != nil {
		return err
	}

	const keyRDNS = "rdns"
	_, ok = discovery[keyRDNS]
	if ok {
		return fmt.Errorf("%s: %s: %w", keyDiscovery, keyRDNS, errors.ErrUnexpectedValue)
	}

	const keyEnabled = "enabled"
	discovery[keyRDNS] = yObj{
		keyEnabled: false,
	}

	conf[SchemaVersionKey] = target

	return nil
}
