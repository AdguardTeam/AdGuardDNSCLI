package cmd

import (
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/AdguardTeam/AdGuardDNSCLI/internal/agdcnet"
	"github.com/AdguardTeam/AdGuardDNSCLI/internal/client"
	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/golibs/netutil"
	"github.com/AdguardTeam/golibs/timeutil"
)

// defaultClientCleanupIvl is the default interval to run the client storage
// cleanup.
//
// TODO(e.burkov):  Make configurable.
const defaultClientCleanupIvl = 5 * time.Minute

// defaultClientValidityIvl is the default interval for which a client
// identified by [client.DefaultHumanIDSource] is considered valid.
const defaultClientValidityIvl = 1 * time.Hour

// staticUpstreams is a set of upstream configurations mapped to question
// domains.  Its keys should be valid non-FQDNs, and its values must not be nil.
type staticUpstreams map[string]*proxy.UpstreamConfig

// staticUpstreamConfigs is a set of client-specific upstream configurations
// mapped to subnets.  Its keys, if not empty, should be valid prefixes, and its
// values must be valid.
type staticUpstreamConfigs map[netip.Prefix]staticUpstreams

// macStaticUpstreamConfigs is a set of client-specific upstream configurations
// mapped to MAC addresses.  Its keys, if not empty, should be valid MACs, and
// its values must be valid.
type macStaticUpstreamConfigs map[agdcnet.MAC]staticUpstreams

// hostnameStaticUpstreamConfigs is a set of client-specific upstream
// configurations mapped to hostname.  Its keys, if not empty, should be valid
// hostnames, and its values must be valid.
type hostnameStaticUpstreamConfigs map[string]staticUpstreams

// staticClients is a set of static clients mapped to their subnets.  Its keys,
// if not empty, must be valid prefixes, and its values must be valid.
type staticClients map[netip.Prefix]client.StaticClientConfig

// macStaticClients is a set of static clients mapped to their MAC addresses.
// Its keys, if not empty, must be valid MACs, and its values must be valid.
type macStaticClients map[agdcnet.MAC]client.StaticClientConfig

// hostnameStaticClients is a set of static clients mapped to their hostnames.
// Its keys, if not empty, must be valid hostnames, and its values must be
// valid.
type hostnameStaticClients map[string]client.StaticClientConfig

// autodeviceClients is a set of autodevice clients mapped to their subnets.
// Its keys, if not empty, must be valid prefixes, and its values must be valid.
type autodeviceClients map[netip.Prefix]client.AutodeviceClientConfig

// newClientStorage creates a [client.Storage].  All arguments except rdnsConf
// must not be nil.
//
// TODO(f.setrakov): Consider using a struct here.
func newClientStorage(
	baseLogger *slog.Logger,
	privateUps *proxy.UpstreamConfig,
	staticUps staticUpstreamConfigs,
	autodeviceUps autodeviceClients,
	cacheConf *cacheConfig,
	macStaticUps macStaticUpstreamConfigs,
	macSrc client.MACSource,
	hostnameStaticUps hostnameStaticUpstreamConfigs,
	rdnsConf *rdnsConfig,
) (s client.Storage) {
	staticCli := staticUps.newStaticClients(cacheConf)
	macStaticCli := macStaticUps.newMacStaticClients(cacheConf)
	hostnameStaticCli := hostnameStaticUps.newHostnameStaticClients(cacheConf)

	var humanIDSrc client.HumanIDSource = client.EmptyHumanIDSource{}
	if len(autodeviceUps) > 0 {
		humanIDSrc = newHumanIDSource(privateUps)
	}

	clientStrgConf := &client.DefaultStorageConfig{
		Logger:              baseLogger.With(slogutil.KeyPrefix, "client_storage"),
		Clock:               timeutil.SystemClock{},
		Static:              staticCli,
		DiscoveredMAC:       macStaticCli,
		MACSource:           macSrc,
		DiscoveredHostnames: hostnameStaticCli,
		RDNSResolver:        newRDNSResolver(rdnsConf, privateUps),
		HumanIDSource:       humanIDSrc,
		Autodevice:          autodeviceUps,
		UpstreamConstructor: client.DefaultUpstreamConstructor{},
		// TODO(e.burkov):  Consider making configurable.
		Identifiable: netutil.SubnetSetFunc(client.IsIdentifiable),
		CleanupIvl:   defaultClientCleanupIvl,
		CacheSize:    cacheConf.ClientSize,
		CacheEnabled: cacheConf.Enabled,
	}

	return client.NewDefaultStorage(clientStrgConf)
}

// newRDNSResolver returns properly initialized rDNS resolver.  If conf is not
// nil and conf.Enabled is true, privateUps must be valid according to
// [proxy.ValidatePrivateConfig].
func newRDNSResolver(conf *rdnsConfig, privateUps *proxy.UpstreamConfig) (r agdcnet.RDNSResolver) {
	if conf == nil || !conf.Enabled {
		return agdcnet.EmptyRDNSResolver{}
	}

	return agdcnet.NewDefaultRDNSResolver(&agdcnet.DefaultRDNSResolverConfig{
		Clock:          timeutil.SystemClock{},
		UpstreamConfig: privateUps,
	})
}

// newHumanIDSource creates a [client.HumanIDSource] based on the given private
// upstream configuration.  If private has no upstreams, the returned source
// won't use it.  private must not be nil.
func newHumanIDSource(private *proxy.UpstreamConfig) (hs client.HumanIDSource) {
	defaultSrc := client.NewDefaultHumanIDSource(&client.DefaultHumanIDSourceConfig{
		Clock:       timeutil.SystemClock{},
		ValidityIvl: defaultClientValidityIvl,
	})

	if len(private.Upstreams) == 0 {
		return defaultSrc
	}

	rdnsResolver := agdcnet.NewDefaultRDNSResolver(&agdcnet.DefaultRDNSResolverConfig{
		Clock:          timeutil.SystemClock{},
		UpstreamConfig: private,
	})

	rdnsSrc := client.NewRDNSIDSource(&client.RDNSIDSourceConfig{
		RDNSResolver: rdnsResolver,
		Clock:        timeutil.SystemClock{},
	})

	return client.ConsequentHumanIDSource{
		rdnsSrc,
		defaultSrc,
	}
}

// newStaticClients creates a set of static clients based on upsConfs.  c must
// not be nil.
func (upsConfs staticUpstreamConfigs) newStaticClients(c *cacheConfig) (clients staticClients) {
	clients = make(staticClients, len(upsConfs))

	for _, pref := range slices.SortedFunc(maps.Keys(upsConfs), netip.Prefix.Compare) {
		for _, domain := range slices.Sorted(maps.Keys(upsConfs[pref])) {
			clients.addStaticClient(pref, domain, upsConfs[pref][domain], c)
		}
	}

	return clients
}

// addStaticClient adds a static client for the given subnet and domain to cs.
// conf must not be nil, and c must not be nil.  pref must be a valid subnet or
// empty, and domain must be a valid non-FQDN.
func (cs staticClients) addStaticClient(
	pref netip.Prefix,
	domain string,
	conf *proxy.UpstreamConfig,
	c *cacheConfig,
) {
	upsConf := proxy.NewCustomUpstreamConfig(conf, c.Enabled, c.ClientSize, false)

	cliConf, ok := cs[pref]
	if !ok {
		cliConf = client.StaticClientConfig{}
		cs[pref] = cliConf
	}

	cliConf[domain] = client.NewStaticClient(upsConf)
}

// newMacStaticClients creates a set of static clients based on upsConfs keyed
// by MAC addresses.  c must not be nil.
func (u macStaticUpstreamConfigs) newMacStaticClients(
	c *cacheConfig,
) (clients macStaticClients) {
	clients = make(macStaticClients, len(u))

	for _, mac := range slices.SortedFunc(maps.Keys(u), agdcnet.MAC.Compare) {
		for _, domain := range slices.Sorted(maps.Keys(u[mac])) {
			clients.addMACStaticClient(mac, domain, u[mac][domain], c)
		}
	}

	return clients
}

// addMACStaticClient adds a static client for the given MAC address and domain
// to cs.  conf and c must not be nil.  mac must be a valid MAC address, and
// domain must be a valid non-FQDN.
//
// TODO(m.kazantsev):  DRY with [staticClients.addStaticClient].
func (cs macStaticClients) addMACStaticClient(
	mac agdcnet.MAC,
	domain string,
	conf *proxy.UpstreamConfig,
	c *cacheConfig,
) {
	upsConf := proxy.NewCustomUpstreamConfig(conf, c.Enabled, c.ClientSize, false)

	cliConf, ok := cs[mac]
	if !ok {
		cliConf = client.StaticClientConfig{}
		cs[mac] = cliConf
	}

	cliConf[domain] = client.NewStaticClient(upsConf)
}

// newHostnameStaticClients creates a set of static clients based on upsConfs
// keyed by hostnames.  c must not be nil.
func (u hostnameStaticUpstreamConfigs) newHostnameStaticClients(
	c *cacheConfig,
) (clients hostnameStaticClients) {
	clients = make(hostnameStaticClients, len(u))

	for _, hostname := range slices.SortedFunc(maps.Keys(u), strings.Compare) {
		for _, domain := range slices.Sorted(maps.Keys(u[hostname])) {
			clients.addHostnameStaticClient(hostname, domain, u[hostname][domain], c)
		}
	}

	return clients
}

// addHostnameStaticClient adds a static client for the given hostname and
// domain to cs.  conf and c must not be nil.  hostname must be a valid
// hostname, and domain must be a valid non-FQDN.
//
// TODO(m.kazantsev):  DRY with [staticClients.addStaticClient].
func (cs hostnameStaticClients) addHostnameStaticClient(
	hostname string,
	domain string,
	conf *proxy.UpstreamConfig,
	c *cacheConfig,
) {
	upsConf := proxy.NewCustomUpstreamConfig(conf, c.Enabled, c.ClientSize, false)

	cliConf, ok := cs[hostname]
	if !ok {
		cliConf = client.StaticClientConfig{}
		cs[hostname] = cliConf
	}

	cliConf[domain] = client.NewStaticClient(upsConf)
}
