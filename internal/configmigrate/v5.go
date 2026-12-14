package configmigrate

import (
	"context"
	"fmt"
	"time"

	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/timeutil"
)

// migrateTo5 migrates the configuration from version 4 to version 5.  It adds
// the client_discovery object with the ARP sub-object set to disabled:
//
// # Before:
//
//	schema_version: 4
//
// # After:
//
//	client_discovery:
//	    arp:
//	        enabled: false
//	        refresh_interval: 1m
//	schema_version: 5
func (m *Migrator) migrateTo5(ctx context.Context, conf yObj) (err error) {
	const (
		target SchemaVersion = 5
		key                  = "client_discovery"
	)

	_, ok := conf[key]
	if ok {
		return fmt.Errorf("%s: %w", key, errors.ErrUnexpectedValue)
	}

	conf[key] = yObj{
		"arp": yObj{
			"enabled":          false,
			"refresh_interval": timeutil.Duration(time.Minute).String(),
		},
	}

	conf[SchemaVersionKey] = target

	return nil
}
