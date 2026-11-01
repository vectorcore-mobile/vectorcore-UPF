// Package peer provides shared Diameter peer connectivity and route
// selection for every one of this SMF's Diameter applications (Gx and Gy,
// as of the Stage C fix-up documented in
// docs/compliance/phase10d-unified-diameter-manager.md). Ported from
// vectorcore-mme's internal/diameter/peer (a read-only structural
// reference — that project's MME uses the identical pattern across its
// S6a/S13/SGd/SLg Diameter applications: one *Manager, N applications
// registering their own command handlers into its shared mux), adapted to
// this project's log/slog logging and to a config-agnostic Config/
// PeerConfig pair (this package does not import internal/config/smf,
// matching how internal/smf/gx.Config and internal/smf/dataplane's FTEID/
// DedicatedBearerQoS are local copies rather than importing the config
// package directly).
//
// Unlike vectorcore-mme's s6a.Handlers (which owns the Manager and
// registers S13/SGd/SLg's handlers on their behalf — an ownership
// hierarchy that made sense there because S6a predates and is more
// "foundational" than the other three), this project's Gx and Gy are peer
// applications with no ownership relationship. So instead of one
// application package building the shared mux for the others, the Manager
// itself exposes Handle (register a command handler) and EnableApplication
// (advertise a Vendor-Specific-Application-Id in CER/CEA) as public,
// repeatable calls — any number of independent application packages can
// register on the same Manager instance without needing to know about each
// other's command codes or AVP handling. cmd/vectorcore-smf/main.go
// constructs one Manager and hands it to both gx.New and gy.New.
//
// This is transport/connection-management infrastructure, not a 3GPP
// Diameter application in itself (RFC 6733's base protocol — CER/CEA,
// DWR/DWA, peer state — is implementation-defined connection management,
// not an application-specific wire format), so nothing in this package
// carries CLAUDE.md's C16/C19 spec-constant citation requirement. The
// Diameter Application-IDs a caller advertises via EnableApplication (e.g.
// Gx's 16777238, TS 29.212 §5.1; Gy's 4, RFC 4006) are cited in the
// calling application's own package, not here.
//
// Unlike Phase 9's original gx.Client (a single hardcoded TCP dial with no
// reconnect), this Manager supports: automatic reconnect with backoff,
// multiple peers with priority-based failover, both TCP and SCTP transport,
// per-connection DSCP/QoS marking, and an application-agnostic
// EnableApplication/Handle/SelectPeer surface so more than one Diameter
// application shares one Manager, one peer list, and one CER/CEA handshake
// per configured peer. A peer that only advertises Gx's Application-Id in
// its own CER is only ever selected for Gx requests (SelectPeer filters by
// which application a peer actually advertised) — so one shared peer list
// is correct whether an operator's PCRF and OCS are the same physical node
// or genuinely separate ones; this package does not need to know which.
package peer

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"github.com/fiorix/go-diameter/v4/diam/sm"
	"github.com/fiorix/go-diameter/v4/diam/sm/smpeer"
	"github.com/ishidawataru/sctp"

	"vectorcore-upf/internal/diameter/transportqos"
)

// RelayApplicationID is RFC 6733 §6.11's reserved Application-Id (all bits
// set) advertised by a Diameter relay/proxy agent willing to route any
// application. Base-protocol constant, not this project's own.
const RelayApplicationID uint32 = 0xffffffff

type State string

const (
	Disconnected State = "Disconnected"
	Connecting   State = "Connecting"
	CEAPending   State = "CEA-Pending"
	Ready        State = "Ready"
	Suspect      State = "Suspect"
	Down         State = "Down"
)

// Config is this Manager's transport/peer-routing configuration —
// deliberately application-agnostic (see package doc comment): which
// Diameter applications get advertised is controlled by each application
// package's own call to EnableApplication/Handle on the shared Manager
// instance constructed from this Config.
type Config struct {
	OriginHost, OriginRealm string
	// VendorID is this node's own Vendor-Id AVP in CER/CEA (RFC 6733
	// §5.3.3) — the Diameter node's identity, distinct from which
	// Vendor-Specific-Application-Ids it advertises via EnableApplication.
	// Shared across every application on this Manager (there is one
	// Diameter node, this SMF, regardless of how many applications it
	// runs) — 10415 (3GPP) is what Gx alone used to set per-application
	// before this fix-up; kept as the shared value since every current and
	// anticipated application here is a 3GPP interface. 0 omits the AVP.
	VendorID uint32
	// ProductName is this node's Product-Name AVP (RFC 6733 §5.3.7),
	// likewise shared rather than per-application as it was before this
	// fix-up ("vectorcore-smf-gx"/"vectorcore-smf-gy") — one Diameter node
	// has one product identity regardless of how many applications it
	// speaks.
	ProductName string
	// BindAddress, left empty, structurally disables the inbound listener
	// (Start's own gate: `if cfg.BindAddress != "" { go m.listen(...) }`).
	// This SMF's own wiring (cmd/vectorcore-smf/main.go) must never set
	// this — see internal/smf/gx's and internal/smf/gy's package doc
	// comments for why (the hard PCEF/client-only scope boundary, shared
	// by every application on this one Manager).
	BindAddress   string
	BindTransport string // "tcp" (default) or "sctp"; applies only with BindAddress set
	RetryDelay    time.Duration
	// WatchdogInterval is the DWR interval (RFC 6733 §5.5.3,
	// implementation-defined, not spec-fixed). 0 falls back to 5s
	// (matching vectorcore-mme's own hardcoded default) — preserved as a
	// config knob because Stage C Phase 9's gx.watchdog_interval_seconds
	// predates this package and must not silently regress.
	WatchdogInterval time.Duration
	QoS              QoSConfig
	Peers            []PeerConfig
}

// QoSConfig is deliberately process-wide, not per-peer (matching
// vectorcore-mme's own DiameterPeerConfig.UnmarshalYAML, which rejects a
// per-peer qos key) — a single Diameter traffic class policy per process.
type QoSConfig struct {
	DSCP *int
}

// PeerConfig is one configured outbound Diameter peer.
type PeerConfig struct {
	Name      string
	Address   string
	Transport string // "tcp" (default) or "sctp"
	Priority  *int   // lower wins; nil falls back to configured order
}

// Peer is a selected, ready peer for one transaction. DestinationHost is
// empty for relay routes.
type Peer struct {
	Name            string
	Address         string
	Transport       string
	OriginHost      string
	OriginRealm     string
	Priority        *int
	ConfigOrder     int
	SelectionType   string
	DestinationHost string
	Connection      diam.Conn
}

type record struct {
	config      PeerConfig
	order       int
	state       State
	conn        diam.Conn
	originHost  string
	originRealm string
	apps        map[uint32]bool
	lastDWA     time.Time
	failures    uint64
}

type application struct {
	vendorID uint32
	appID    uint32
}

// handlerEntry is one application's command-handler registration, kept in
// registration order purely so Manager.buildMux's mux.HandleIdx calls are
// deterministic run to run (doesn't affect correctness — go-diameter's mux
// dispatches by (AppID, Code, Request) regardless of registration order —
// but makes test/log output stable).
type handlerEntry struct {
	cmdIndex diam.CommandIndex
	handler  diam.HandlerFunc
}

type Manager struct {
	cfg      Config
	log      *slog.Logger
	mu       sync.RWMutex
	peers    []*record
	apps     []application
	handlers []handlerEntry

	listener  net.Listener
	done      chan struct{}
	closeOnce sync.Once
}

// New constructs a Manager from cfg. It does not connect yet — an
// application package must call EnableApplication and Handle to register
// itself, then (once every application sharing this Manager has done so)
// something calls Start.
func New(cfg Config, log *slog.Logger) *Manager {
	m := &Manager{cfg: cfg, log: log, done: make(chan struct{})}
	for i, p := range cfg.Peers {
		m.peers = append(m.peers, &record{config: p, order: i, state: Disconnected, apps: make(map[uint32]bool)})
	}
	return m
}

// EnableApplication adds (vendorID, appID) to the Vendor-Specific-
// Application-Id AVPs advertised in this Manager's CER/CEA. Must be called
// before Start. Safe to call more than once for different applications
// sharing this Manager (e.g. Gx and Gy, per the Stage C fix-up documented
// in docs/compliance/phase10d-unified-diameter-manager.md).
func (m *Manager) EnableApplication(vendorID, appID uint32) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.apps = append(m.apps, application{vendorID: vendorID, appID: appID})
}

// Handle registers handler for the given command index on this Manager's
// shared mux — the seam that lets independent application packages (Gx,
// Gy, ...) each install their own command handlers without needing to
// know about each other's command codes. Must be called before Start (the
// registered set is read once per new connection, in connectLoop/listen,
// to build that connection's sm.StateMachine — see buildMux); calling it
// after Start would race a concurrent buildMux read with no defined
// outcome for which connections see the new handler.
func (m *Manager) Handle(cmdIndex diam.CommandIndex, handler diam.HandlerFunc) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.handlers = append(m.handlers, handlerEntry{cmdIndex: cmdIndex, handler: handler})
}

// buildMux constructs a fresh sm.StateMachine for one Diameter connection,
// installing every handler registered via Handle plus onCER (so this
// Manager can observe inbound capability exchange for peer-state
// tracking) — the internal replacement for what used to be an
// externally-supplied Factory function owned by a single application.
func (m *Manager) buildMux(onCER diam.HandlerFunc) *sm.StateMachine {
	settings := &sm.Settings{
		OriginHost:  datatype.DiameterIdentity(m.cfg.OriginHost),
		OriginRealm: datatype.DiameterIdentity(m.cfg.OriginRealm),
		ProductName: datatype.UTF8String(m.cfg.ProductName),
		OnCER:       onCER,
	}
	if m.cfg.VendorID != 0 {
		settings.VendorID = datatype.Unsigned32(m.cfg.VendorID)
	}
	mux := sm.New(settings)
	m.mu.RLock()
	handlers := m.handlers
	m.mu.RUnlock()
	for _, h := range handlers {
		mux.HandleIdx(h.cmdIndex, h.handler)
	}
	return mux
}

// Start maintains every configured outbound peer and optional inbound
// listener. It blocks until Close is called.
func (m *Manager) Start() error {
	for _, p := range m.peers {
		go m.connectLoop(p)
	}
	if m.cfg.BindAddress != "" {
		go m.listen(m.cfg.BindTransport)
	}
	<-m.done
	return nil
}

// Close stops accepting new peer connections, closes the inbound listener
// (if any) and every established peer connection, and signals connectLoop
// goroutines to stop retrying. Safe to call multiple times.
func (m *Manager) Close() error {
	m.closeOnce.Do(func() { close(m.done) })

	m.mu.Lock()
	ln := m.listener
	m.listener = nil
	conns := make([]diam.Conn, 0, len(m.peers))
	for _, p := range m.peers {
		if p.conn != nil {
			conns = append(conns, p.conn)
			p.conn = nil
			p.state = Disconnected
		}
	}
	m.mu.Unlock()

	var err error
	if ln != nil {
		err = ln.Close()
	}
	for _, c := range conns {
		c.Close()
	}
	return err
}

func (m *Manager) retryDelay() time.Duration {
	if m.cfg.RetryDelay > 0 {
		return m.cfg.RetryDelay
	}
	return 5 * time.Second
}

func (m *Manager) connectLoop(p *record) {
	for {
		select {
		case <-m.done:
			return
		default:
		}
		m.setState(p, Connecting)
		mux := m.buildMux(nil)
		cli := m.client(mux)
		m.setState(p, CEAPending)
		conn, err := m.dial(cli, p.config)
		if err != nil {
			m.mu.Lock()
			p.failures++
			p.state = Down
			m.mu.Unlock()
			m.log.Warn("diameter: peer connection failed", "peer_name", p.config.Name, "peer_address", p.config.Address, "transport", p.config.Transport, "error", err)
			select {
			case <-time.After(m.retryDelay()):
			case <-m.done:
				return
			}
			continue
		}
		if tos, configured, _ := transportqos.TOS(m.cfg.QoS.DSCP); configured {
			m.log.Info("diameter: outbound QoS configured", "transport", p.config.Transport, "peer_name", p.config.Name, "peer_address", p.config.Address, "dscp", *m.cfg.QoS.DSCP, "tos", fmt.Sprintf("0x%02x", tos))
		}
		m.learn(p, conn)
		if notifier, ok := conn.(diam.CloseNotifier); ok {
			select {
			case <-notifier.CloseNotify():
			case <-m.done:
				return
			}
		} else {
			<-m.done
			return
		}
		m.mu.Lock()
		if p.conn == conn {
			p.conn = nil
			p.state = Down
		}
		m.mu.Unlock()
		m.log.Warn("diameter: peer disconnected", "peer_name", p.config.Name, "peer_address", p.config.Address)
		select {
		case <-time.After(m.retryDelay()):
		case <-m.done:
			return
		}
	}
}

func (m *Manager) client(mux *sm.StateMachine) *sm.Client {
	apps := make([]*diam.AVP, 0, len(m.apps))
	seenVendor := make(map[uint32]bool)
	var vendors []*diam.AVP
	for _, a := range m.apps {
		apps = append(apps, vendorSpecificAuthApplication(a.vendorID, a.appID))
		if !seenVendor[a.vendorID] {
			seenVendor[a.vendorID] = true
			vendors = append(vendors, diam.NewAVP(avp.SupportedVendorID, avp.Mbit, 0, datatype.Unsigned32(a.vendorID)))
		}
	}
	wd := m.cfg.WatchdogInterval
	if wd <= 0 {
		wd = 5 * time.Second
	}
	return &sm.Client{Dict: dict.Default, Handler: mux, MaxRetransmits: 3, RetransmitInterval: time.Second, EnableWatchdog: true, WatchdogInterval: wd,
		SupportedVendorID:           vendors,
		VendorSpecificApplicationID: apps,
	}
}

func vendorSpecificAuthApplication(vendor, application uint32) *diam.AVP {
	return diam.NewAVP(avp.VendorSpecificApplicationID, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(vendor)),
		diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(application)),
	}})
}

func (m *Manager) dial(cli *sm.Client, p PeerConfig) (diam.Conn, error) {
	if p.Transport == "sctp" {
		// go-diameter's SCTP dialer wraps the association as a Diameter
		// MultistreamConn, requests SCTP streams, and sets Diameter PPID
		// 46. Bind the association to the route-selected local IP —
		// without this, Linux can advertise every local SCTP address and
		// peers that key admission by source IP may reject it.
		local, err := routeLocalAddress(p.Address)
		if err != nil {
			return nil, fmt.Errorf("resolve SCTP local address for %s: %w", p.Address, err)
		}
		laddr, err := sctp.ResolveSCTPAddr("sctp", local)
		if err != nil {
			return nil, fmt.Errorf("resolve SCTP local address for %s: %w", p.Address, err)
		}
		raddr, err := sctp.ResolveSCTPAddr("sctp", p.Address)
		if err != nil {
			return nil, fmt.Errorf("resolve SCTP peer address for %s: %w", p.Address, err)
		}
		socketCfg := &sctp.SocketConfig{
			InitMsg: sctp.InitMsg{NumOstreams: diam.MaxOutboundSCTPStreams, MaxInstreams: diam.MaxInboundSCTPStreams},
			Control: func(network, address string, raw syscall.RawConn) error {
				return transportqos.Control(m.cfg.QoS.DSCP)(network, address, raw)
			},
		}
		raw, err := socketCfg.Dial("sctp", laddr, raddr)
		if err != nil {
			return nil, fmt.Errorf("dial SCTP peer %s: %w", p.Address, err)
		}
		if err := transportqos.Apply(m.cfg.QoS.DSCP, raw); err != nil {
			_ = raw.Close()
			return nil, fmt.Errorf("apply SCTP QoS for %s: %w", p.Address, err)
		}
		return cli.NewConn(diam.NewSCTPConn(raw), p.Address)
	}
	dialer := net.Dialer{Control: transportqos.Control(m.cfg.QoS.DSCP)}
	raw, err := dialer.DialContext(context.Background(), "tcp", p.Address)
	if err != nil {
		return nil, fmt.Errorf("dial TCP peer %s: %w", p.Address, err)
	}
	if err := transportqos.Apply(m.cfg.QoS.DSCP, raw); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("apply TCP QoS for %s: %w", p.Address, err)
	}
	return cli.NewConn(raw, p.Address)
}

func routeLocalAddress(remote string) (string, error) {
	conn, err := net.Dial("udp", remote)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	addr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || addr.IP == nil {
		return "", fmt.Errorf("no local IP selected for %s", remote)
	}
	return net.JoinHostPort(addr.IP.String(), "0"), nil
}

func (m *Manager) listen(transport string) {
	mux := m.buildMux(m.observeInboundCER)
	handler := capture{manager: m, next: mux}
	if transport == "sctp" {
		addr, err := sctp.ResolveSCTPAddr("sctp", m.cfg.BindAddress)
		if err != nil {
			m.log.Error("diameter: resolve SCTP listener", "error", err)
			return
		}
		socketCfg := &sctp.SocketConfig{
			InitMsg: sctp.InitMsg{NumOstreams: diam.MaxOutboundSCTPStreams, MaxInstreams: diam.MaxInboundSCTPStreams},
			Control: func(network, address string, raw syscall.RawConn) error {
				return transportqos.Control(m.cfg.QoS.DSCP)(network, address, raw)
			},
		}
		rawListener, err := socketCfg.Listen("sctp", addr)
		if err != nil {
			m.log.Error("diameter: SCTP listen failed", "error", err)
			return
		}
		ln := qosSCTPListener{SCTPListener: rawListener, dscp: m.cfg.QoS.DSCP}
		m.mu.Lock()
		m.listener = ln
		m.mu.Unlock()
		m.log.Info("diameter: listening", "transport", transport, "address", m.cfg.BindAddress)
		m.logQoS(transport)
		if err := diam.Serve(ln, handler); err != nil {
			select {
			case <-m.done:
			default:
				m.log.Error("diameter: SCTP listener stopped", "error", err)
			}
		}
		return
	}
	lc := net.ListenConfig{Control: transportqos.Control(m.cfg.QoS.DSCP)}
	rawListener, err := lc.Listen(context.Background(), "tcp", m.cfg.BindAddress)
	if err != nil {
		m.log.Error("diameter: TCP listen failed", "error", err)
		return
	}
	ln := qosListener{Listener: rawListener, dscp: m.cfg.QoS.DSCP}
	m.mu.Lock()
	m.listener = ln
	m.mu.Unlock()
	m.log.Info("diameter: listening", "transport", transport, "address", m.cfg.BindAddress)
	m.logQoS(transport)
	if err := diam.Serve(ln, handler); err != nil {
		select {
		case <-m.done:
		default:
			m.log.Error("diameter: TCP listener stopped", "error", err)
		}
	}
}

func (m *Manager) logQoS(transport string) {
	if tos, configured, _ := transportqos.TOS(m.cfg.QoS.DSCP); configured {
		m.log.Info("diameter: outbound QoS configured", "transport", transport, "dscp", *m.cfg.QoS.DSCP, "tos", fmt.Sprintf("0x%02x", tos))
	}
}

func (m *Manager) observeInboundCER(c diam.Conn, msg *diam.Message) {
	if match := m.matchRemote(c); match != nil {
		m.setState(match, CEAPending)
	}
}

type capture struct {
	manager *Manager
	next    diam.Handler
}

func (c capture) ServeDIAM(conn diam.Conn, msg *diam.Message) {
	c.next.ServeDIAM(conn, msg)
	if msg.Header.CommandCode == diam.CapabilitiesExchange {
		if match := c.manager.matchRemote(conn); match != nil {
			if _, ok := smpeer.FromContext(conn.Context()); ok {
				c.manager.learn(match, conn)
			}
		}
	}
}

func (m *Manager) matchRemote(c diam.Conn) *record {
	m.mu.RLock()
	defer m.mu.RUnlock()
	remoteHost, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	for _, p := range m.peers {
		host, _, _ := net.SplitHostPort(p.config.Address)
		if host == remoteHost {
			return p
		}
	}
	return nil
}

func (m *Manager) learn(p *record, c diam.Conn) {
	meta, ok := smpeer.FromContext(c.Context())
	if !ok {
		m.setState(p, Suspect)
		return
	}
	m.mu.Lock()
	p.conn, p.originHost, p.originRealm, p.state = c, string(meta.OriginHost), string(meta.OriginRealm), Ready
	p.apps = make(map[uint32]bool)
	for _, app := range meta.Applications {
		p.apps[app] = true
	}
	p.lastDWA = time.Now()
	m.mu.Unlock()
	m.logCapabilities(p)
}

func (m *Manager) logCapabilities(p *record) {
	m.mu.RLock()
	apps := make([]uint32, 0, len(p.apps))
	for app := range p.apps {
		if app != RelayApplicationID {
			apps = append(apps, app)
		}
	}
	relay := p.apps[RelayApplicationID]
	host, realm, state := p.originHost, p.originRealm, p.state
	m.mu.RUnlock()
	sort.Slice(apps, func(i, j int) bool { return apps[i] < apps[j] })
	m.log.Info("diameter: peer capabilities learned", "peer_name", p.config.Name, "peer_address", p.config.Address, "transport", p.config.Transport, "origin_host", host, "origin_realm", realm, "direct_apps", apps, "relay_supported", relay, "state", string(state))
}

func (m *Manager) setState(p *record, state State) { m.mu.Lock(); p.state = state; m.mu.Unlock() }

// ReportTransactionFailure marks a peer suspect so new requests can fail
// over immediately while its connection loop recovers it.
func (m *Manager) ReportTransactionFailure(name string) {
	m.mu.Lock()
	for _, p := range m.peers {
		if p.config.Name == name {
			p.failures++
			p.state = Suspect
			conn := p.conn
			// Remove the stale reference before closing it. SelectPeer can
			// no longer hand a closed SCTP/TCP descriptor to another
			// transaction, while CloseNotify wakes the connection loop for
			// reconnection.
			p.conn = nil
			m.mu.Unlock()
			if conn != nil {
				conn.Close()
			}
			m.log.Warn("diameter: peer invalidated after transaction write failure", "peer_name", name)
			return
		}
	}
	m.mu.Unlock()
}

// PeerStatus is a point-in-time snapshot of one configured Diameter peer,
// for OAM/API reporting — unlike Peer, it is not a routing decision and has
// no live connection handle.
type PeerStatus struct {
	Name        string
	Address     string
	Transport   string
	State       State
	OriginHost  string
	OriginRealm string
	LastDWA     time.Time
	Failures    uint64
}

// Snapshot returns the current status of every configured Diameter peer, in
// configured order.
func (m *Manager) Snapshot() []PeerStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]PeerStatus, 0, len(m.peers))
	for _, p := range m.peers {
		out = append(out, PeerStatus{
			Name:        p.config.Name,
			Address:     p.config.Address,
			Transport:   p.config.Transport,
			State:       p.state,
			OriginHost:  p.originHost,
			OriginRealm: p.originRealm,
			LastDWA:     p.lastDWA,
			Failures:    p.failures,
		})
	}
	return out
}

// SelectPeer prefers a ready direct application peer, then a ready relay.
func (m *Manager) SelectPeer(app uint32, realm string) (*Peer, error) {
	// Held until the result is built: the chosen record's conn and
	// identity change under m.mu on reconnect and Close (found during
	// audit C-4: reading them after RUnlock was a data race).
	m.mu.RLock()
	defer m.mu.RUnlock()
	direct, relay := []*record{}, []*record{}
	connected := 0
	for _, p := range m.peers {
		if p.state != Ready || p.conn == nil {
			continue
		}
		connected++
		if p.apps[app] {
			direct = append(direct, p)
		} else if p.apps[RelayApplicationID] {
			relay = append(relay, p)
		}
	}
	candidates, kind := direct, "direct"
	if len(candidates) == 0 {
		candidates, kind = relay, "relay"
	}
	if len(candidates) == 0 {
		m.log.Warn("diameter: no peer available", "requested_app", app, "destination_realm", realm, "connected_peers", connected, "relay_peers", len(relay), "direct_candidates", len(direct))
		return nil, fmt.Errorf("no Diameter peer available for app=%d realm=%s", app, realm)
	}
	sort.SliceStable(candidates, func(i, j int) bool { return before(candidates[i], candidates[j]) })
	p := candidates[0]
	result := &Peer{Name: p.config.Name, Address: p.config.Address, Transport: p.config.Transport, OriginHost: p.originHost, OriginRealm: p.originRealm, Priority: p.config.Priority, ConfigOrder: p.order, SelectionType: kind, Connection: p.conn}
	if kind == "direct" {
		result.DestinationHost = p.originHost
	}
	priority := -1
	if p.config.Priority != nil {
		priority = *p.config.Priority
	}
	m.log.Info("diameter: selected peer", "requested_app", app, "destination_realm", realm, "selected_peer", result.Name, "selection_type", kind, "priority", priority, "config_order", result.ConfigOrder, "reason", "direct application route preferred over relay; priority/config order breaks ties")
	return result, nil
}

// HasReadyPeer reports whether a Ready direct-application or relay peer
// exists for app, without performing (or logging) an actual route
// selection. Intended for readiness/health probes, which run far more often
// than real Diameter requests and would otherwise flood the log with
// SelectPeer's per-request routing decisions.
func (m *Manager) HasReadyPeer(app uint32) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, p := range m.peers {
		if p.state != Ready || p.conn == nil {
			continue
		}
		if p.apps[app] || p.apps[RelayApplicationID] {
			return true
		}
	}
	return false
}

// SelectPeerForDestination honours an explicit Destination-Host. It selects
// a direct peer only when that peer is the addressed host and advertises
// app; otherwise a relay is permitted to carry the request.
func (m *Manager) SelectPeerForDestination(app uint32, realm, destinationHost string) (*Peer, error) {
	if destinationHost == "" {
		return m.SelectPeer(app, realm)
	}
	m.mu.RLock()
	defer m.mu.RUnlock() // see SelectPeer
	var direct, relay []*record
	for _, p := range m.peers {
		if p.state != Ready || p.conn == nil {
			continue
		}
		if p.apps[app] && strings.EqualFold(p.originHost, destinationHost) {
			direct = append(direct, p)
		} else if p.apps[RelayApplicationID] {
			relay = append(relay, p)
		}
	}
	candidates := direct
	kind := "direct-exact-host"
	if len(candidates) == 0 {
		candidates, kind = relay, "relay"
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no Diameter peer available for app=%d realm=%s destination_host=%s", app, realm, destinationHost)
	}
	sort.SliceStable(candidates, func(i, j int) bool { return before(candidates[i], candidates[j]) })
	p := candidates[0]
	return &Peer{Name: p.config.Name, Address: p.config.Address, Transport: p.config.Transport, OriginHost: p.originHost, OriginRealm: p.originRealm, Priority: p.config.Priority, ConfigOrder: p.order, SelectionType: kind, DestinationHost: destinationHost, Connection: p.conn}, nil
}

func before(a, b *record) bool {
	if a.config.Priority != nil && b.config.Priority != nil && *a.config.Priority != *b.config.Priority {
		return *a.config.Priority < *b.config.Priority
	}
	if a.config.Priority != nil && b.config.Priority == nil {
		return true
	}
	if a.config.Priority == nil && b.config.Priority != nil {
		return false
	}
	return a.order < b.order
}
