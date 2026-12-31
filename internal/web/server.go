// Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/fdefilippo/softether-webadmin/internal/audit"
	"github.com/fdefilippo/softether-webadmin/internal/config"
	"github.com/fdefilippo/softether-webadmin/internal/rpc"
	"github.com/fdefilippo/softether-webadmin/internal/rpcapi"
	"github.com/fdefilippo/softether-webadmin/internal/setup"
	"github.com/fdefilippo/softether-webadmin/internal/softether"
	"github.com/fdefilippo/softether-webadmin/internal/wireguard"
)

const (
	maxBodyBytes = 1 << 20
	// A state other than "password set" is re-probed by the first request
	// that finds the last probe older than staleRetry, so that the pages
	// recover soon after the server does; /status (polled every 3 s) uses
	// the shorter statusMaxAge.
	staleRetry   = 5 * time.Second
	statusMaxAge = 2 * time.Second
	// setupTimeout bounds setup.Manager.Complete, which runs detached from
	// the request context.
	setupTimeout = 60 * time.Second
	// probeTimeout bounds an on-demand probe (it is detached from the
	// request that triggered it).
	probeTimeout = 15 * time.Second

	// The two roles: a session whose credential has a user name is a
	// Virtual Hub Administrator's (see roleOf).
	roleServerAdmin = "server_admin"
	roleHubAdmin    = "hub_admin"
)

// roleOf is the audit role of the session: roleHubAdmin when its credential
// has a user name (the Hub the server accepted it for), otherwise
// roleServerAdmin. requireServerAdmin and View.ServerAdmin use the same rule.
func roleOf(sess *Session) string { return credRole(sess.Cred) }

// credRole is roleOf for a credential that has no session yet (a login).
func credRole(cred rpc.Credential) string {
	if cred.Username != "" {
		return roleHubAdmin
	}
	return roleServerAdmin
}

// homePath is the first page of the session: the dashboard for the server
// administrator, the Status page of their Hub for a Virtual Hub
// Administrator.
func homePath(sess *Session) string {
	if sess.Cred.Username == "" {
		return "/dashboard"
	}
	return hubStatusPath(sess.Hub)
}

// hubStatusPath is the Status page of the Virtual Hub hub.
func hubStatusPath(hub string) string { return hubURL("/hub/status", hub) }

// Deps are the collaborators of the Server. Client is the one and only
// *rpc.Client of the process (shared with Prober and Setup, so that trust on
// first use cannot race); all of Cfg, Client, Prober, Setup and Sessions are
// required. Audit may be nil (no audit output) and Now defaults to time.Now.
type Deps struct {
	Cfg      config.Config
	Client   *rpc.Client
	Pins     rpc.PinStore
	API      rpcapi.API
	Prober   softether.Prober
	Setup    *setup.Manager
	Sessions *SessionStore
	Audit    *audit.Logger
	Now      func() time.Time
	// GOOS is the operating system that messages giving commands are
	// written for; runtime.GOOS when empty.
	GOOS string
}

// Server is the HTTP handler of the web admin. It is created by NewServer;
// the probe loop (RunProbeLoop) keeps its view of the VPN server's state
// current.
type Server struct {
	d             Deps
	rnd           Renderer
	cat           Catalog
	limiter       *LoginLimiter
	pre           *preCSRF
	handler       http.Handler
	protectedPort uint32

	rpcGate sync.RWMutex // lock order: rpcGate then mu
	objects ObjectLocks

	probeMu sync.Mutex // at most one on-demand probe at a time

	mu       sync.RWMutex // guards the fields below
	stateGen uint64
	state    softether.State
	probed   bool
	probedAt time.Time
	mismatch rpc.CertMismatchError // valid while state == StateCertMismatch

	saved saveState // the global "not saved" warning: see flushConfig

	// wgReg is the panel's WireGuard registry, wireguard.json in the state
	// directory; without a state directory it is absent (every Load fails).
	wgReg *wireguard.Registry
	// once are the one-time tokens of the forms that must not act twice.
	once *onceTokens
	// pending are the restores of a configuration awaiting confirmation,
	// one per session (handlers_config_restore.go).
	pending *pendingStore
	// backups are the copies of the configuration each session downloaded,
	// which a change of the Internet services needs (handlers_internet.go).
	backups *backupMarks
	// certBundles are the certificates just created, each with its key,
	// awaiting download, one per session (handlers_hub_cert_create.go).
	certBundles *certBundleStore
	// clusterPending are the changes of the clustering configuration awaiting
	// confirmation, one per session, each with the password of the controller
	// (handlers_cluster.go).
	clusterPending *clusterPendingStore
	// role is the role in a cluster the server last reported (serverRole).
	role serverRole
	// restart is the wait for the restart of the server after a restore.
	restart restartTiming
	// ddnsChangeTimeout is how long the change of the DDNS hostname may take
	// (handlers_internet_ddns.go); the tests shorten it.
	ddnsChangeTimeout time.Duration

	routes []string // every pattern registered on the mux, in order (routeMux)
}

// routeMux is the server's ServeMux, which also keeps every pattern
// registered on it: the authorization test walks them all, and fails on a
// route it does not know.
type routeMux struct {
	*http.ServeMux
	patterns []string
}

// Handle registers h for pattern and records the pattern.
func (m *routeMux) Handle(pattern string, h http.Handler) {
	m.ServeMux.Handle(pattern, h)
	m.patterns = append(m.patterns, pattern)
}

// HandleFunc registers h for pattern and records the pattern (it shadows the
// ServeMux's own, which would not).
func (m *routeMux) HandleFunc(pattern string, h func(http.ResponseWriter, *http.Request)) {
	m.Handle(pattern, http.HandlerFunc(h))
}

// NewServer builds the handler tree. It panics if the embedded assets are
// broken, which is a build error, not a runtime condition.
func NewServer(d Deps) *Server {
	if d.Now == nil {
		d.Now = time.Now
	}
	cat, err := EmbeddedCatalogs()
	if err != nil {
		panic("web: " + err.Error())
	}
	rnd, err := NewRenderer(cat, EmbeddedTemplates())
	if err != nil {
		panic("web: " + err.Error())
	}
	host, _ := os.Hostname() // on error the host name stays empty and is not shown
	s := &Server{
		d:                 d,
		protectedPort:     protectedListenerPort(d.Cfg.SoftEtherURL),
		rnd:               rnd.WithLogger(d.Audit.Slog()).WithHost(host),
		cat:               cat,
		limiter:           NewLoginLimiter(d.Cfg.LoginMaxFailures, d.Cfg.LoginWindow, d.Now),
		pre:               newPreCSRF(d.Now),
		wgReg:             wireguard.OpenRegistry(wgRegistryPath(d.Cfg.StateDir)),
		once:              newOnceTokens(d.Now),
		pending:           newPendingStore(d.Now),
		backups:           &backupMarks{},
		certBundles:       newCertBundleStore(d.Now),
		clusterPending:    newClusterPendingStore(d.Now),
		restart:           restartTiming{wait: restartWait, poll: restartPoll},
		ddnsChangeTimeout: ddnsChangeTimeout,
	}
	// Read through s so that the path is the one configured now. A read
	// error is logged when it first appears or changes, not on every page.
	var adminIPMu sync.Mutex
	var adminIPLast string
	s.rnd = s.rnd.WithAdminIP(func() (softether.Isolation, error) {
		iso, err := softether.ClassifyAdminIP(s.d.Cfg.AdminIPPath)
		msg := ""
		if err != nil {
			msg = err.Error()
		}
		adminIPMu.Lock()
		changed := msg != adminIPLast
		adminIPLast = msg
		adminIPMu.Unlock()
		if changed && err != nil {
			s.d.Audit.Slog().Warn("cannot read adminip.txt", "err", msg)
		}
		return iso, err
	})

	s.rnd = s.rnd.WithUnsaved(s.unsaved)

	auth := func(h http.HandlerFunc) http.Handler { return RequireSession(d.Sessions, CSRF(h)) }
	mux := &routeMux{ServeMux: http.NewServeMux()}
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(StaticFS())))
	mux.Handle("GET /lang", LangHandler())
	mux.Handle("GET /{$}", http.HandlerFunc(s.root))
	mux.Handle("GET /setup", s.preForm("setup", http.HandlerFunc(s.setupForm)))
	mux.Handle("POST /setup", s.deferFlushAudit(s.preForm("setup", http.HandlerFunc(s.setupSubmit))))
	mux.Handle("GET /login", s.preForm("login", http.HandlerFunc(s.loginForm)))
	mux.Handle("POST /login", s.preForm("login", http.HandlerFunc(s.loginSubmit)))
	mux.Handle("POST /logout", auth(s.logout))
	// Every page of the server administrator may write, and so Flush: its
	// config_flush events follow the handler's own audit (deferFlushAudit).
	admin := func(h http.HandlerFunc) http.Handler {
		return s.deferFlushAudit(RequireSession(d.Sessions, CSRF(s.requireServerAdmin(h))))
	}
	// adminMultipart is admin for a multipart form: the form is parsed (by
	// parse) before the CSRF check reads its token.
	adminMultipart := func(parse func(http.Handler) http.Handler, h http.HandlerFunc) http.Handler {
		return s.deferFlushAudit(RequireSession(d.Sessions, s.requireServerAdmin(parse(CSRF(h)))))
	}
	// The Virtual Hub Administrator has no dashboard: hubAdminHome sends
	// them to their Hub before requireServerAdmin would refuse.
	mux.Handle("GET /dashboard", s.deferFlushAudit(RequireSession(d.Sessions, CSRF(s.hubAdminHome(s.requireServerAdmin(http.HandlerFunc(s.dashboard)))))))
	// The pages of a Virtual Hub's section, for both roles (spec 5.2).
	hubSection := func(h http.HandlerFunc) http.Handler {
		return s.deferFlushAudit(RequireSession(d.Sessions, CSRF(s.requireHubAccess(h))))
	}
	// hubSectionMultipart is hubSection for a multipart form: parse reads it
	// before the CSRF check reads its token, and before the guard reads its
	// hub (the order of cascadeSectionMultipart).
	hubSectionMultipart := func(parse func(http.Handler) http.Handler, h http.HandlerFunc) http.Handler {
		return s.deferFlushAudit(RequireSession(d.Sessions, parse(CSRF(s.requireHubAccess(h)))))
	}
	// The Cascade Connection pages, for both roles: the Virtual Hub
	// Administrator's own Hub, any Hub or none (the general list) for the
	// server administrator (spec 5.8).
	cascadeSection := func(h http.HandlerFunc) http.Handler {
		return s.deferFlushAudit(RequireSession(d.Sessions, CSRF(s.cascadeAccess(h))))
	}
	// cascadeSectionMultipart is cascadeSection for a multipart form: parse
	// reads it before the CSRF check reads its token, and before the guard
	// reads its hub.
	cascadeSectionMultipart := func(parse func(http.Handler) http.Handler, h http.HandlerFunc) http.Handler {
		return s.deferFlushAudit(RequireSession(d.Sessions, parse(CSRF(s.cascadeAccess(h)))))
	}
	mux.Handle("GET /hub/status", hubSection(s.hubStatus))
	mux.Handle("GET /hub/properties", hubSection(s.hubProperties))
	mux.Handle("POST /hub/online", hubSection(s.hubOnline))
	mux.Handle("POST /hub/settings", hubSection(s.hubSettings))
	mux.Handle("POST /hub/password", hubSection(s.hubPassword))
	mux.Handle("GET /hub/properties/admin", hubSection(s.hubAdminOptions))
	mux.Handle("POST /hub/properties/admin", hubSection(s.hubAdminOptionsSave))
	mux.Handle("GET /hub/properties/ext", hubSection(s.hubExtOptions))
	mux.Handle("POST /hub/properties/ext", hubSection(s.hubExtOptionsSave))
	mux.Handle("GET /hub/properties/message", hubSection(s.hubMessage))
	mux.Handle("POST /hub/properties/message", hubSection(s.hubMessageSave))
	mux.Handle("GET /hub/properties/radius", hubSection(s.hubRadius))
	mux.Handle("POST /hub/properties/radius", hubSection(s.hubRadiusSave))
	mux.Handle("GET /hub/properties/log", hubSection(s.hubLog))
	mux.Handle("POST /hub/properties/log", hubSection(s.hubLogSave))
	mux.Handle("GET /hub/pick", hubSection(s.hubPick))
	mux.Handle("GET /hub/logfiles", hubSection(s.hubLogFiles))
	mux.Handle("GET /hub/logfiles/download", hubSection(s.hubLogDownload))
	mux.Handle("GET /hub/users", hubSection(s.hubUsers))
	mux.Handle("GET /hub/users/new", hubSection(s.hubUserNew))
	mux.Handle("POST /hub/users/new", hubSectionMultipart(s.userMultipart(), s.hubUserCreate))
	mux.Handle("POST /hub/users/delete", hubSection(s.hubUserDelete))
	mux.Handle("GET /hub/user", hubSection(s.hubUser))
	mux.Handle("POST /hub/user", hubSection(s.hubUserGeneralSave))
	mux.Handle("GET /hub/user/auth", hubSection(s.hubUserAuth))
	mux.Handle("POST /hub/user/auth", hubSectionMultipart(s.userMultipart(), s.hubUserAuthSave))
	mux.Handle("GET /hub/user/cert", hubSection(s.hubUserCert))
	mux.Handle("GET /hub/user/policy", hubSection(s.hubUserPolicy))
	mux.Handle("POST /hub/user/policy", hubSection(s.hubUserPolicySave))
	mux.Handle("GET /hub/user/stats", hubSection(s.hubUserStats))
	mux.Handle("GET /hub/groups", hubSection(s.hubGroups))
	mux.Handle("GET /hub/groups/new", hubSection(s.hubGroupNew))
	mux.Handle("POST /hub/groups/new", hubSection(s.hubGroupCreate))
	mux.Handle("POST /hub/groups/delete", hubSection(s.hubGroupDelete))
	mux.Handle("GET /hub/group", hubSection(s.hubGroup))
	mux.Handle("POST /hub/group", hubSection(s.hubGroupSave))
	mux.Handle("GET /hub/group/members", hubSection(s.hubGroupMembers))
	mux.Handle("POST /hub/group/members", hubSection(s.hubGroupMembersSave))
	mux.Handle("GET /hub/group/policy", hubSection(s.hubGroupPolicy))
	mux.Handle("POST /hub/group/policy", hubSection(s.hubGroupPolicySave))
	mux.Handle("GET /hub/sessions", hubSection(s.hubSessions))
	mux.Handle("GET /hub/session", hubSection(s.hubSession))
	mux.Handle("POST /hub/sessions/disconnect", hubSection(s.hubSessionDisconnect))
	mux.Handle("GET /hub/sessions/mac", hubSection(s.hubMacTable))
	mux.Handle("GET /hub/sessions/ip", hubSection(s.hubIPTable))
	mux.Handle("POST /hub/sessions/mac/delete", hubSection(s.hubTableDelete(tableMAC)))
	mux.Handle("POST /hub/sessions/ip/delete", hubSection(s.hubTableDelete(tableIP)))
	mux.Handle("GET /hub/certs", hubSection(s.hubCerts))
	mux.Handle("GET /hub/certs/ca", hubSection(s.hubCA))
	mux.Handle("GET /hub/certs/ca.pem", hubSection(s.hubCAPEM))
	mux.Handle("POST /hub/certs/add", hubSectionMultipart(s.caMultipart(), s.hubCAAdd))
	mux.Handle("POST /hub/certs/delete", hubSection(s.hubCADelete))
	mux.Handle("GET /hub/certs/crl", hubSection(s.hubCRL))
	mux.Handle("GET /hub/certs/crl/new", hubSection(s.hubCRLNew))
	mux.Handle("GET /hub/certs/crl/edit", hubSection(s.hubCRLEdit))
	mux.Handle("POST /hub/certs/crl/save", hubSectionMultipart(s.crlMultipart(), s.hubCRLSave))
	mux.Handle("POST /hub/certs/crl/delete", hubSection(s.hubCRLDelete))
	mux.Handle("GET "+certCreatePath, hubSection(s.hubCertCreatePage))
	mux.Handle("POST "+certCreatePath, hubSectionMultipart(s.certCreateMultipart(), s.hubCertCreate))
	mux.Handle("GET "+certCreatePath+"/download", hubSection(s.hubCertCreateDownload))
	mux.Handle("GET /hub/access", hubSection(s.hubAccessList))
	mux.Handle("POST /hub/access/toggle", hubSection(s.hubAccessToggle))
	mux.Handle("POST /hub/access/delete", hubSection(s.hubAccessDelete))
	mux.Handle("GET /hub/access/rule", hubSection(s.hubAccessRule))
	mux.Handle("POST /hub/access/rule", hubSection(s.hubAccessRuleSave))
	mux.Handle("GET /hub/access/ip", hubSection(s.hubAccessIP))
	mux.Handle("GET /hub/access/ip/rule", hubSection(s.hubAccessIPRule))
	mux.Handle("POST /hub/access/ip/rule", hubSection(s.hubAccessIPSave))
	mux.Handle("POST /hub/access/ip/delete", hubSection(s.hubAccessIPDelete))
	mux.Handle("GET /hub/securenat", hubSection(s.hubSecureNAT))
	mux.Handle("POST /hub/securenat/enable", hubSection(s.hubSecureNATEnable))
	mux.Handle("POST /hub/securenat/disable", hubSection(s.hubSecureNATDisable))
	mux.Handle("GET /hub/securenat/settings", hubSection(s.hubSecureNATSettings))
	mux.Handle("POST /hub/securenat/settings", hubSection(s.hubSecureNATSettingsSave))
	mux.Handle("GET /hub/securenat/nat", hubSection(s.hubSecureNATNat))
	mux.Handle("GET /hub/securenat/dhcp", hubSection(s.hubSecureNATDhcp))
	mux.Handle("GET /server/pick", admin(s.hubsPick))
	mux.Handle("GET /server/listeners", admin(s.listeners))
	for _, action := range []string{"create", "enable", "disable", "delete"} {
		mux.Handle("POST /server/listeners/"+action, admin(s.listenerAction))
	}
	mux.Handle("POST /server/listeners/udp", admin(s.listenersUDP))
	mux.Handle("GET "+connectionsPath, admin(s.connections))
	mux.Handle("GET "+connectionsPath+"/info", admin(s.connectionInfo))
	mux.Handle("POST "+connectionsPath+"/disconnect", admin(s.connectionDisconnect))
	mux.Handle("GET /server/cipher", admin(s.cipher))
	mux.Handle("POST /server/cipher", admin(s.cipherSubmit))
	mux.Handle("GET /server/protocols", admin(s.protocols))
	mux.Handle("GET /server/log", admin(s.serverLog))
	mux.Handle("GET /server/log/download", admin(s.serverLogDownload))
	mux.Handle("GET /server/log/syslog", admin(s.syslogPage))
	mux.Handle("POST /server/log/syslog", admin(s.syslogSave))
	mux.Handle("GET /server/config", admin(s.configPage))
	mux.Handle("GET /server/config/download", admin(s.configDownload))
	mux.Handle("POST "+configRestorePath, adminMultipart(s.configMultipart, s.configRestoreUpload))
	mux.Handle("POST "+configRestorePath+"/apply", admin(s.configRestoreApply))
	mux.Handle("POST "+configRestorePath+"/cancel", admin(s.configRestoreCancel))
	mux.Handle("GET "+configFactoryPath, admin(s.factoryPage))
	mux.Handle("POST "+configFactoryPath, admin(s.factoryApply))
	mux.Handle("GET "+clusterPath, admin(s.clusterPage))
	mux.Handle("POST "+clusterPath, admin(s.clusterPost))
	mux.Handle("POST "+clusterPath+"/apply", admin(s.clusterApply))
	mux.Handle("POST "+clusterPath+"/cancel", admin(s.clusterCancel))
	mux.Handle("GET "+clusterStatusPath, admin(s.clusterStatus))
	mux.Handle("GET "+clusterMemberPath, admin(s.clusterMember))
	mux.Handle("GET "+clusterMemberPath+"/cert", admin(s.clusterMemberCert))
	mux.Handle("GET "+internetPath, admin(s.internetPage))
	mux.Handle("POST "+internetPath, admin(s.internetPost))
	mux.Handle("POST "+internetPath+"/apply", admin(s.internetApply))
	mux.Handle("GET "+ddnsPath, admin(s.ddnsPage))
	mux.Handle("POST "+ddnsPath+"/hostname", admin(s.ddnsHostnameSave))
	mux.Handle("POST "+ddnsPath+"/proxy", admin(s.ddnsProxySave))
	mux.Handle("GET "+azurePath, admin(s.azurePage))
	mux.Handle("POST "+azurePath, admin(s.azureSave))
	mux.Handle("GET "+keepPath, admin(s.keepPage))
	mux.Handle("POST "+keepPath, admin(s.keepSave))
	mux.Handle("POST "+specialPath, admin(s.specialSave))
	mux.Handle("POST /server/protocols/compat", admin(s.protocolsCompat))
	mux.Handle("POST /server/protocols/ipsec", admin(s.protocolsIPsec))
	mux.Handle("GET /server/protocols/etherip", admin(s.etherIP))
	mux.Handle("POST /server/protocols/etherip/add", admin(s.etherIPAdd))
	mux.Handle("POST /server/protocols/etherip/delete", admin(s.etherIPDelete))
	mux.Handle("GET /server/protocols/wireguard", admin(s.wireGuard))
	mux.Handle("POST /server/protocols/wireguard/psk", admin(s.wireGuardPSK))
	mux.Handle("POST /server/protocols/wireguard/endpoint", admin(s.wireGuardEndpoint))
	mux.Handle("GET /server/protocols/wireguard/clients", admin(s.wireGuardClients))
	mux.Handle("GET /server/protocols/wireguard/network", admin(s.wireGuardNetwork))
	mux.Handle("POST /server/protocols/wireguard/network", admin(s.wireGuardNetworkSave))
	mux.Handle("GET /server/protocols/wireguard/new", admin(s.wireGuardNew))
	mux.Handle("POST /server/protocols/wireguard/new", admin(s.wireGuardNewSave))
	mux.Handle("POST /server/protocols/wireguard/add", admin(s.wireGuardAdd))
	mux.Handle("GET /server/protocols/wireguard/register", admin(s.wireGuardRegister))
	mux.Handle("POST /server/protocols/wireguard/register", admin(s.wireGuardRegisterSave))
	mux.Handle("POST /server/protocols/wireguard/delete", admin(s.wireGuardDelete))
	mux.Handle("GET /server/protocols/openvpn", admin(s.openVPN))
	mux.Handle("POST /server/protocols/openvpn", admin(s.openVPNSave))
	mux.Handle("GET /server/protocols/openvpn/config.zip", admin(s.openVPNConfig))
	mux.Handle("GET /hubs", admin(s.hubs))
	mux.Handle("GET /hubs/new", admin(s.hubsNew))
	mux.Handle("POST /hubs/new", admin(s.hubsCreate))
	mux.Handle("POST /hubs/online", admin(s.hubsOnline))
	mux.Handle("POST /hubs/delete", admin(s.hubsDelete))
	mux.Handle("GET /cascades", cascadeSection(s.cascades))
	mux.Handle("GET /cascades/new", cascadeSection(s.cascadesNew))
	mux.Handle("POST /cascades/new", cascadeSectionMultipart(s.cascadesMultipart(), s.cascadesCreate))
	mux.Handle("GET /cascades/status", cascadeSection(s.cascadeStatusPage))
	mux.Handle("GET /cascades/connection", cascadeSection(s.cascadeConnectionPage))
	mux.Handle("POST /cascades/connection", cascadeSectionMultipart(s.cascadeConnectionMultipart(), s.cascadeConnectionSave))
	mux.Handle("GET /cascades/servercert", cascadeSection(s.cascadeServerCertPage))
	mux.Handle("POST /cascades/servercert", cascadeSection(s.cascadeServerCertCheck))
	mux.Handle("POST /cascades/servercert/upload", cascadeSectionMultipart(s.cascadeServerCertMultipart(), s.cascadeServerCertUpload))
	mux.Handle("POST /cascades/servercert/presented", cascadeSection(s.cascadeServerCertPresented))
	mux.Handle("POST /cascades/servercert/remove", cascadeSection(s.cascadeServerCertRemove))
	mux.Handle("GET /cascades/proxy", cascadeSection(s.cascadeProxyPage))
	mux.Handle("POST /cascades/proxy", cascadeSection(s.cascadeProxySave))
	mux.Handle("GET /cascades/advanced", cascadeSection(s.cascadeAdvancedPage))
	mux.Handle("POST /cascades/advanced", cascadeSection(s.cascadeAdvancedSave))
	mux.Handle("GET /cascades/policy", cascadeSection(s.cascadePolicyPage))
	mux.Handle("POST /cascades/policy", cascadeSection(s.cascadePolicySave))
	mux.Handle("POST /cascades/rename", cascadeSection(s.cascadeRename))
	mux.Handle("POST /cascades/online", cascadeSection(s.cascadeOnlineAction))
	mux.Handle("POST /cascades/reconnect", cascadeSection(s.cascadeReconnect))
	mux.Handle("POST /cascades/delete", cascadeSection(s.cascadeDelete))
	mux.Handle("GET /bridges", admin(s.bridges))
	mux.Handle("GET /bridges/new", admin(s.bridgesNew))
	mux.Handle("POST /bridges/new", admin(s.bridgesCreate))
	mux.Handle("POST /bridges/delete", admin(s.bridgesDelete))
	mux.Handle("GET "+bridgesVLanPath, admin(s.bridgesVLan))
	mux.Handle("POST "+bridgesVLanPath, admin(s.bridgesVLanSet))
	mux.Handle("GET "+easySetupPath, admin(s.easySetupPage))
	mux.Handle("POST "+easySetupPath, admin(s.easySetupPost))
	mux.Handle("POST "+easySetupPath+"/apply", admin(s.easySetupApply))
	mux.Handle("GET "+easySetupTasksPath, admin(s.easySetupTasks))
	mux.Handle("GET /l3switches", admin(s.l3List))
	mux.Handle("GET /l3switches/status", admin(s.l3Status))
	mux.Handle("GET /l3switches/interfaces", admin(s.l3Interfaces))
	mux.Handle("GET /l3switches/routes", admin(s.l3Routes))
	mux.Handle("GET /l3switches/new", admin(s.l3New))
	mux.Handle("POST /l3switches/new", admin(s.l3Create))
	mux.Handle("POST /l3switches/start", admin(s.l3Start))
	mux.Handle("POST /l3switches/stop", admin(s.l3Stop))
	mux.Handle("POST /l3switches/delete", admin(s.l3Delete))
	mux.Handle("POST /l3switches/interfaces/add", admin(s.l3IfAdd))
	mux.Handle("POST /l3switches/interfaces/delete", admin(s.l3IfDelete))
	mux.Handle("POST /l3switches/routes/add", admin(s.l3RouteAdd))
	mux.Handle("POST /l3switches/routes/delete", admin(s.l3RouteDelete))
	mux.Handle("GET /server/certificate", admin(s.certificate))
	mux.Handle("GET /server/certificate/download", admin(s.certificateDownload))
	mux.Handle("POST /server/certificate/generate", admin(s.certificateGenerate))
	mux.Handle("POST /server/certificate/upload", adminMultipart(s.certificateUploadMultipart(), s.certificateUpload))
	mux.Handle("POST /adminip/restrict", admin(s.restrictAdminIP))
	mux.Handle("POST /config/flush", admin(s.configFlush))
	mux.Handle("GET /status", http.HandlerFunc(s.status))
	mux.Handle("GET /unreachable", s.optionalSession(http.HandlerFunc(s.unreachable)))
	mux.Handle("GET /certmismatch", s.optionalSession(http.HandlerFunc(s.certMismatch)))

	s.routes = mux.patterns
	s.handler = SecurityHeaders(limitBody(s.gate(mux.ServeMux)))
	return s
}

// preForm protects a form page outside RequireSession with the pre-session
// CSRF check. When the check fails (expired token, daemon restarted, cookie
// blocked) the form is shown again with a fresh token and a localized
// message, status 403.
func (s *Server) preForm(page string, h http.Handler) http.Handler {
	return s.pre.protect(h, func(w http.ResponseWriter, r *http.Request) {
		s.rnd.PageStatus(w, r, http.StatusForbidden, page, formData{Error: "csrf.expired"})
	})
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.handler.ServeHTTP(w, r) }

// limitBody caps every request body at maxBodyBytes before any form parsing,
// but the upload of a configuration to restore, which has its own limit
// (configBodyLimit).
func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit := int64(maxBodyBytes)
		if r.Method == http.MethodPost && r.URL.Path == configRestorePath {
			limit = configBodyLimit
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		next.ServeHTTP(w, r)
	})
}

// optionalSession puts the session, if the request has a valid one, in the
// context without redirecting otherwise: the safety pages are shown to
// everybody, but a logged-in user gets the logout button on them.
func (s *Server) optionalSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie(SessionCookie); err == nil {
			if sess, ok := s.d.Sessions.Get(c.Value); ok {
				r = r.WithContext(withSession(r.Context(), sess))
			}
		}
		next.ServeHTTP(w, r)
	})
}

// --- probe state -----------------------------------------------------------

// setState records st (cause is the error behind an unreachable state, mm
// the fingerprints of a certificate mismatch) and writes it to the journal
// when it differs from the previous one.
func (s *Server) setState(st softether.State, mm *rpc.CertMismatchError, cause error) {
	s.mu.Lock()
	prev, prevMM, wasProbed := s.state, s.mismatch, s.probed
	s.state, s.probed, s.probedAt = st, true, s.d.Now()
	s.mismatch = rpc.CertMismatchError{}
	if st == softether.StateCertMismatch && mm != nil {
		s.mismatch = *mm
	}
	changed := !wasProbed || prev != st || prevMM != s.mismatch
	cur := s.mismatch
	s.mu.Unlock()
	if changed {
		s.logState(st, cur, cause)
	}
}

// logState writes a state change to the journal: INFO for a server that
// answers, WARN (with the error, or the fingerprints) otherwise.
func (s *Server) logState(st softether.State, mm rpc.CertMismatchError, cause error) {
	const msg = "vpn server state changed"
	l := s.d.Audit.Slog()
	switch st {
	case softether.StatePasswordSet, softether.StateEmptyPassword:
		l.Info(msg, "state", st.String())
	case softether.StateCertMismatch:
		l.Warn(msg, "state", st.String(), "pinned", mm.Pinned, "presented", mm.Presented)
	default:
		errText := "unknown"
		if cause != nil {
			errText = cause.Error()
		}
		l.Warn(msg, "state", st.String(), "err", errText)
	}
}

func (s *Server) snapshot() (st softether.State, probed bool, at time.Time) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state, s.probed, s.probedAt
}

// ProbeOnce probes the VPN server, records the state, lets the setup manager
// align the setup token with it and drops the expired sessions (so that they
// do not keep a SoftEther password in memory). It returns the state. A probe
// cut short by the cancellation of ctx (shutdown) changes nothing and returns
// the last known state (unreachable if none).
func (s *Server) ProbeOnce(ctx context.Context) softether.State {
	var st softether.State
	gen, err := s.withRPC(ctx, func(ctx context.Context) error { var err error; st, err = s.d.Prober.Probe(ctx); return err })
	if errors.Is(ctx.Err(), context.Canceled) {
		if last, probed, _ := s.snapshot(); probed {
			return last
		}
		return softether.StateUnreachable
	}
	cur := s.publishProbe(ctx, gen, st, err)
	s.d.Audit.Slog().Debug("probe", "state", st.String(), "current", cur.String())
	return cur
}

// RunProbeLoop calls ProbeOnce immediately and then every Cfg.ProbeInterval
// until ctx is done.
func (s *Server) RunProbeLoop(ctx context.Context) {
	interval := s.d.Cfg.ProbeInterval
	if interval <= 0 {
		interval = time.Minute
	}
	s.ProbeOnce(ctx)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.ProbeOnce(ctx)
		}
	}
}

// probeIfStale returns the last known state, probing first when there is
// none yet or it is older than maxAge. Concurrent callers share one probe.
func (s *Server) probeIfStale(ctx context.Context, maxAge time.Duration) softether.State {
	s.probeMu.Lock()
	defer s.probeMu.Unlock()
	if st, probed, at := s.snapshot(); probed && s.d.Now().Sub(at) <= maxAge {
		return st
	}
	return s.probeDetached(ctx)
}

// probeNow probes right away, whatever the age of the last probe; it is used
// where a cached state cannot be trusted (a successful login).
func (s *Server) probeNow(ctx context.Context) softether.State {
	s.probeMu.Lock()
	defer s.probeMu.Unlock()
	return s.probeDetached(ctx)
}

// probeDetached runs ProbeOnce bounded by probeTimeout. The probe serves
// every visitor and updates the shared state: it must not be cut short (and
// so report "unreachable") because the browser that happened to trigger it
// went away. The caller holds probeMu.
func (s *Server) probeDetached(ctx context.Context) softether.State {
	pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), probeTimeout)
	defer cancel()
	return s.ProbeOnce(pctx)
}

// currentState is the state used for routing. A healthy server (password
// set) is trusted until the next scheduled probe; every other state is
// re-checked at most every staleRetry.
func (s *Server) currentState(ctx context.Context) softether.State {
	st, probed, _ := s.snapshot()
	if probed && st == softether.StatePasswordSet {
		return st
	}
	return s.probeIfStale(ctx, staleRetry)
}

// publishState runs while the caller holds the gate.
func (s *Server) publishState(st softether.State, err error) {
	var mm *rpc.CertMismatchError
	errors.As(err, &mm)
	s.setState(st, mm, err)
}

// observe records, from a failed call made by a handler, that the server is
// unreachable or presents another certificate, and reports whether err was
// one of the two.
func (s *Server) observe(gen uint64, err error) (page string, ok bool) {
	if errors.Is(err, context.Canceled) {
		return "", false
	}
	s.publishCurrent(gen, func() {
		var mm *rpc.CertMismatchError
		switch {
		case errors.As(err, &mm):
			s.setState(softether.StateCertMismatch, mm, err)
			page, ok = "/certmismatch", true
		case errors.Is(err, rpc.ErrUnreachable):
			s.setState(softether.StateUnreachable, nil, err)
			page, ok = "/unreachable", true
		}
	})
	return
}

// stateTarget is the only page reachable in state st, or "" when the server
// is healthy (password set) and every page is.
func stateTarget(st softether.State) string {
	switch st {
	case softether.StatePasswordSet:
		return ""
	case softether.StateEmptyPassword:
		return "/setup"
	case softether.StateCertMismatch:
		return "/certmismatch"
	}
	return "/unreachable"
}

// gate routes by the last probed state (before any handler runs):
//
//   - empty password: everything goes to /setup;
//   - certificate mismatch: everything goes to /certmismatch;
//   - unreachable: everything goes to /unreachable (sessions are kept);
//   - password set: /setup, /unreachable and /certmismatch are not pages
//     anymore (GET goes to /login, resp. /).
//
// /status, /static/, /lang and /logout are always reachable: /status feeds
// the polling of the "uncertain" page, /logout must work during an outage.
func (s *Server) gate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p == "/status" || p == "/lang" || p == "/logout" || strings.HasPrefix(p, "/static/") {
			next.ServeHTTP(w, r)
			return
		}
		target := stateTarget(s.currentState(r.Context()))
		if target == "" { // password set
			switch {
			case p == "/setup" && r.Method != http.MethodPost:
				s.redirect(w, r, "/login")
				return
			case p == "/unreachable" || p == "/certmismatch":
				s.redirect(w, r, "/")
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if p == target {
			next.ServeHTTP(w, r)
			return
		}
		s.redirect(w, r, target)
	})
}

// --- helpers ---------------------------------------------------------------

// redirect sends the browser to target: 303 for a normal request, HX-Redirect
// for an htmx request, so that htmx navigates the whole page instead of
// swapping the target into a fragment.
func (s *Server) redirect(w http.ResponseWriter, r *http.Request, target string) {
	if r.Header.Get("HX-Request") != "" {
		w.Header().Set("HX-Redirect", target)
		w.WriteHeader(http.StatusOK)
		return
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// text translates key into the language of the request.
func (s *Server) text(r *http.Request, key string, args ...any) string {
	return s.cat.T(Negotiate(r), key, args...)
}

func (s *Server) audit(r *http.Request, e audit.Event) {
	e.RemoteIP = ClientIP(r)
	s.d.Audit.Log(r.Context(), e)
}

// failRPC handles an error of a JSON-RPC call made for the request:
//   - unauthorized with a session credential: the session is destroyed (the
//     password it holds is no longer valid) and the user goes to /login,
//     which says that the session has expired, unless the session holds
//     another password by now (retryStale);
//   - unreachable server or certificate mismatch: the safety pages; the
//     session stays valid;
//   - anything else: a plain 502;
//   - a request that was itself aborted by the client changes nothing.
func (s *Server) failRPC(w http.ResponseWriter, r *http.Request, sess *Session, method string, err error) {
	if r.Context().Err() != nil {
		// The browser disconnected: nobody to answer, and the failure says
		// nothing about the server, so the shared state is left alone.
		return
	}
	switch expired, retry := s.expireSession(w, r, sess, method, err); {
	case expired:
		s.redirect(w, r, "/login?notice="+noticeSessionExpired)
		return
	case retry:
		s.retryStale(w, r)
		return
	}
	var ce *rpcCallError
	if errors.As(err, &ce) {
		if page, ok := s.observe(ce.generation, err); ok {
			s.redirect(w, r, page)
			return
		}
	}
	back := ""
	if r.Method == http.MethodPost {
		back = backURL(r)
		if sess == nil {
			back = r.URL.Path // /login or /setup: show the form again
		}
	}
	if rpc.IsNotSupported(err) {
		// Typically a method of the Developer Edition on the Stable Edition:
		// a property of the server, not a failure.
		s.d.Audit.Slog().Warn("rpc method not supported by the VPN server", "method", method)
		if back == "" && sess != nil {
			back = homePath(sess)
		}
		key := "error.not_supported"
		if s.role.clustered() {
			// In a cluster the server refuses with the same code the functions
			// of a Standalone Server: the page names that reason too.
			key = "error.not_supported_cluster"
		}
		s.errorText(w, r, http.StatusNotImplemented, key, back, method)
		return
	}
	s.d.Audit.Slog().Error("rpc call failed", "method", method, "err", err.Error())
	s.errorText(w, r, http.StatusBadGateway, "error.upstream", back)
}

// expireSession destroys the session sess and clears its cookie when err is
// unauthorized and the password that got it is still the session's (it is no
// longer valid), and reports whether it did (expired). When the session holds
// another password by now (a Virtual Hub Administrator changed the one of
// their Hub while this request, carrying the old one, was running), the
// session stays and retry is true: the request may be sent again. The check
// and the destruction are one step of the store. The caller writes the rest
// of the response.
func (s *Server) expireSession(w http.ResponseWriter, r *http.Request, sess *Session, method string, err error) (expired, retry bool) {
	if !errors.Is(err, rpc.ErrUnauthorized) || sess == nil {
		return false, false
	}
	// The session is changing the password of its own Hub right now: the
	// server may refuse the old one before the session has the new one. The
	// verdict waits for the end of the change, within passwordChangeWait.
	if changing := s.d.Sessions.PasswordChanging(sess.ID); changing != nil {
		t := time.NewTimer(passwordChangeWait)
		select {
		case <-changing:
		case <-r.Context().Done():
		case <-t.C:
		}
		t.Stop()
	}
	// Only the decision is taken while the RPC gate is held; the response
	// is written after publishCurrent has released it.
	gone := false
	expire := func() {
		if gone = s.d.Sessions.DestroyIfPassword(sess.ID, sess.Cred.Password); gone {
			s.pending.Drop(sess.ID)
			s.backups.Drop(sess.ID)
			s.clusterPending.Drop(sess.ID)
		}
	}
	published := false
	var ce *rpcCallError
	if errors.As(err, &ce) {
		published = s.publishCurrent(ce.generation, expire)
	} else { // Errors from callers without a completed RPC carry no generation.
		expire()
		published = true
	}
	switch {
	case !published:
		return false, false
	case !gone:
		s.d.Audit.Slog().Info("unauthorized with a password the session no longer holds", "method", method)
		return false, true
	}
	ClearSessionCookie(w)
	s.audit(r, audit.Event{Action: "session_expired_unauthorized", Role: roleOf(sess), Hub: sess.Hub, Method: method, Result: "unauthorized"})
	return true, false
}

// retryStale answers a request that got 401 with a password its session no
// longer holds (expireSession's retry): a page is asked again, with the
// session's password now; a form is answered "try again", with nothing
// destroyed.
func (s *Server) retryStale(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		s.redirect(w, r, r.URL.RequestURI())
		return
	}
	s.errorText(w, r, http.StatusConflict, "error.session_password_changed", backURL(r))
}

// readFailed answers a failed read of a page. A reply that does not decode
// (the client's or a page's own, softether.ErrMalformed) is logged with the
// method that returned it, never its content, and leads back to the page the
// request is for; any other failure is failRPC's.
func (s *Server) readFailed(w http.ResponseWriter, r *http.Request, sess *Session, method string, gen uint64, err error) {
	if r.Context().Err() == nil && (errors.Is(err, rpc.ErrMalformed) || errors.Is(err, softether.ErrMalformed)) {
		s.d.Audit.Slog().Error("rpc reply malformed", "method", method, "err", err.Error())
		s.errorText(w, r, http.StatusBadGateway, "error.upstream", backURL(r))
		return
	}
	s.failRPC(w, r, sess, method, callError(gen, err))
}

// startSession creates a session for cred, replacing any session the request
// already carried (always a new ID), and sets the cookie. hub is the Virtual
// Hub of a Virtual Hub Administrator as the server spells it, "" for the
// server administrator.
func (s *Server) startSession(w http.ResponseWriter, r *http.Request, cred rpc.Credential, hub string) {
	if c, err := r.Cookie(SessionCookie); err == nil {
		s.d.Sessions.Destroy(c.Value)
		s.pending.Drop(c.Value)
		s.backups.Drop(c.Value)
		s.certBundles.Drop(c.Value)
		s.clusterPending.Drop(c.Value)
	}
	sess := s.d.Sessions.CreateWithHub(cred, hub, Negotiate(r))
	SetSessionCookie(w, sess.ID)
}

// root sends the visitor to the first page of their session (homePath) or
// to the login page (the gate has already dealt with the unhealthy states).
func (s *Server) root(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(SessionCookie); err == nil {
		if sess, ok := s.d.Sessions.Get(c.Value); ok {
			s.redirect(w, r, homePath(sess))
			return
		}
	}
	s.redirect(w, r, "/login")
}
