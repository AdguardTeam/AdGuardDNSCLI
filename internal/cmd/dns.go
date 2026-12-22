package cmd

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"github.com/AdguardTeam/AdGuardDNSCLI/internal/client"
	"github.com/AdguardTeam/AdGuardDNSCLI/internal/dnssvc"
	"github.com/AdguardTeam/AdGuardDNSCLI/internal/macdb"
	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/AdguardTeam/golibs/container"
	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/golibs/netutil"
	"github.com/AdguardTeam/golibs/netutil/arp"
	"github.com/AdguardTeam/golibs/service"
	"github.com/AdguardTeam/golibs/timeutil"
	"github.com/AdguardTeam/golibs/validate"
)

// dnsConfig is the configuration for handling DNS.
type dnsConfig struct {
	// Cache configures the DNS results cache.
	Cache *cacheConfig `yaml:"cache"`

	// Server configures handling of incoming DNS requests.
	Server *serverConfig `yaml:"server"`

	// Bootstrap configures the resolving of upstream's hostnames.
	Bootstrap *bootstrapConfig `yaml:"bootstrap"`

	// Upstream configures the DNS upstream servers.
	Upstream *upstreamConfig `yaml:"upstream"`

	// Fallback configures the fallback DNS upstream servers.
	Fallback *fallbackConfig `yaml:"fallback"`
}

// type check
var _ validate.Interface = (*dnsConfig)(nil)

// Validate implements the [validate.Interface] interface for *dnsConfig.
func (c *dnsConfig) Validate() (err error) {
	if c == nil {
		return errors.ErrNoValue
	}

	validators := container.KeyValues[string, validate.Interface]{{
		Key:   "cache",
		Value: c.Cache,
	}, {
		Key:   "server",
		Value: c.Server,
	}, {
		Key:   "bootstrap",
		Value: c.Bootstrap,
	}, {
		Key:   "upstream",
		Value: c.Upstream,
	}, {
		Key:   "fallback",
		Value: c.Fallback,
	}}

	var errs []error
	for _, v := range validators {
		errs = validate.Append(errs, v.Key, v.Value)
	}

	return errors.Join(errs...)
}

// toInternal converts the DNS configuration to the internal representation.
// clientStorage, general, private, and boot must not be nil.  If private has no
// upstreams, it won't be passed to the internal configuration.
func (c *dnsConfig) toInternal(
	baseLogger *slog.Logger,
	clientStorage client.Storage,
	general *proxy.UpstreamConfig,
	private *proxy.UpstreamConfig,
	boot upstream.Resolver,
) (conf *dnssvc.Config) {
	listenAddrs := make([]netip.AddrPort, 0, len(c.Server.ListenAddresses))
	for _, s := range c.Server.ListenAddresses {
		listenAddrs = append(listenAddrs, s.Address)
	}

	if len(private.Upstreams) == 0 {
		private = nil
	}

	return &dnssvc.Config{
		BaseLogger:       baseLogger,
		ClientStorage:    clientStorage,
		GeneralUpstreams: general,
		Logger:           baseLogger.With(slogutil.KeyPrefix, "dnssvc"),
		// TODO(e.burkov):  Consider making configurable.
		PrivateSubnets:       netutil.SubnetSetFunc(netutil.IsLocallyServed),
		PrivateRDNSUpstreams: private,
		Bootstrap:            boot,
		Cache:                c.Cache.toInternal(),
		Fallbacks:            c.Fallback.toInternal(),
		ClientGetter:         dnssvc.DefaultClientGetter{},
		ListenAddrs:          listenAddrs,
		BindRetry:            c.Server.BindRetry.toInternal(),
		PendingRequests:      c.Server.PendingRequests.toInternal(),
	}
}

// ipPortConfig is the object for configuring an entity having an IP address
// with a port.
type ipPortConfig struct {
	// Address is the address of the server.
	Address netip.AddrPort `yaml:"address"`
}

// type check
var _ validate.Interface = (*ipPortConfig)(nil)

// Validate implements the [validate.Interface] interface for *ipPortConfig.
func (c *ipPortConfig) Validate() (err error) {
	if c == nil {
		return errors.ErrNoValue
	}

	return validate.NotEmpty("address", c.Address)
}

// initDNSService creates and starts the DNS service.  All arguments must not be
// nil.  conf must be valid.
func initDNSService(
	ctx context.Context,
	conf *configuration,
	baseLogger *slog.Logger,
	svcHdlr *serviceHandler,
) (err error) {
	dnsConf, err := newDNSServiceConfig(ctx, conf.DNS, baseLogger, svcHdlr, conf.ClientDiscovery)
	if err != nil {
		// Don't wrap the error, because it is informative enough as is.
		return err
	}

	dnsSvc, err := dnssvc.New(dnsConf)
	if err != nil {
		return fmt.Errorf("creating dns service: %w", err)
	}

	err = dnsSvc.Start(ctx)
	if err != nil {
		return fmt.Errorf("starting dns service: %w", err)
	}

	svcHdlr.add(dnsSvc)

	return nil
}

// newDNSServiceConfig builds a new DNS configuration.  All arguments must not
// be nil.  c must be valid.
func newDNSServiceConfig(
	ctx context.Context,
	c *dnsConfig,
	baseLogger *slog.Logger,
	svcHdlr *serviceHandler,
	cliDisc *clientDiscoveryConfig,
) (conf *dnssvc.Config, err error) {
	boot, closers, err := newResolvers(c.Bootstrap, baseLogger)
	if err != nil {
		return nil, fmt.Errorf("creating resolvers: %w", err)
	}

	svcHdlr.add(closers)

	var (
		generalUps        = &proxy.UpstreamConfig{}
		privateUps        = &proxy.UpstreamConfig{}
		staticUps         = staticUpstreamConfigs{}
		autodeviceUps     = autodeviceClients{}
		macStaticUps      = macStaticUpstreamConfigs{}
		hostnameStaticUps = hostnameStaticUpstreamConfigs{}
	)

	err = newUpstreams(
		c.Upstream,
		baseLogger,
		boot,
		generalUps,
		privateUps,
		staticUps,
		autodeviceUps,
		macStaticUps,
		hostnameStaticUps,
	)
	if err != nil {
		return nil, fmt.Errorf("classifying upstreams: %w", err)
	}

	var macSrc client.MACSource = client.EmptyMACSource{}

	macCache := newMACCache(ctx, baseLogger, macStaticUps, cliDisc)
	if macCache != nil {
		macSrc = macCache

		macDBLogger := baseLogger.With(slogutil.KeyPrefix, "macdb")

		refreshWorker := service.NewRefreshWorker(&service.RefreshWorkerConfig{
			Refresher: macCache,
			Schedule: timeutil.NewConstSchedule(
				time.Duration(cliDisc.ARP.RefreshInterval),
			),
			ErrorHandler: service.NewSlogErrorHandler(
				macDBLogger,
				slog.LevelWarn,
				"refreshing mac cache",
			),
		})

		err = refreshWorker.Start(slogutil.ContextWithLogger(ctx, macDBLogger))
		if err != nil {
			return nil, fmt.Errorf("starting refresh worker: %w", err)
		}

		svcHdlr.add(refreshWorker)
	}

	cs := newClientStorage(
		baseLogger,
		privateUps,
		staticUps,
		autodeviceUps,
		c.Cache,
		macStaticUps,
		macSrc,
		hostnameStaticUps,
		newRDNSConfig(cliDisc),
	)

	err = cs.Start(ctx)
	if err != nil {
		return nil, fmt.Errorf("starting client storage: %w", err)
	}

	svcHdlr.add(cs)

	dnsConf := c.toInternal(baseLogger, cs, generalUps, privateUps, boot)

	return dnsConf, nil
}

// newMACCache creates a new MAC cache if ARP discovery is enabled and there is
// at least one static MAC upstream configured. It initially refreshes the cache
// and returns it.  If ARP discovery is not enabled or there are no static MAC
// upstreams, it returns nil.  l must not be nil.
func newMACCache(
	ctx context.Context,
	l *slog.Logger,
	macStaticUps macStaticUpstreamConfigs,
	cliDisc *clientDiscoveryConfig,
) (c *macdb.Cache) {
	if cliDisc == nil || cliDisc.ARP == nil || !cliDisc.ARP.Enabled || len(macStaticUps) == 0 {
		return nil
	}

	systemARP := arp.NewSystem(ctx, &arp.SystemConfig{
		Logger: l.With(slogutil.KeyPrefix, "arp"),
	})

	c = macdb.NewCache(&macdb.CacheConfig{
		Logger: l.With(slogutil.KeyPrefix, "macdb"),
		ARP:    systemARP,
	})

	// Refresh initially.
	err := c.Refresh(ctx)
	if err != nil {
		l.Warn("refreshing mac cache failed", slogutil.KeyError, err)
	}

	return c
}

// newRDNSConfig returns appropriate rDNS configuration.  If rDNS configuration
// is nil, it returns non-nil config with [defaultRDNSEnabled].
func newRDNSConfig(conf *clientDiscoveryConfig) (rdnsConf *rdnsConfig) {
	if conf != nil && conf.RDNS != nil {
		return conf.RDNS
	}

	return &rdnsConfig{
		Enabled: defaultRDNSEnabled,
	}
}
