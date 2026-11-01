// Package gtpc implements the SMF's single, shared GTPv2-C access
// front-end server: Echo, Create/Modify/Delete Session (and, for S5/S8-C,
// dedicated bearers) for every access type this SMF terminates —
// S5/S8-C (3GPP E-UTRAN via SGW, Stage A Phase 1/2), S2b (untrusted
// non-3GPP/ePDG, Stage D Phase 11), and S2a (trusted non-3GPP/TWAN, Stage
// D Phase 12).
//
// # One shared listener, not three (consolidation fix-up)
//
// Through Stage D Phase 12, S5/S8-C, S2b, and S2a were three separate
// packages (internal/smf/{s5c,s2b,s2a}), each with its own Handler type
// and — originally — its own UDP listener/transport.Conn. This package
// replaces all three: ONE Handler, registered on ONE transport.Conn bound
// to one listen address. An inbound Create Session Request is routed to
// the correct AccessConfig by reading the peer's own declared F-TEID
// Interface Type from its Sender F-TEID IE (instance 0) — an SGW sends
// IFTypeS5S8CSGW (6), an ePDG sends IFTypeS2BePDGGTPC (32), a TWAN sends
// IFTypeS2ATWANGTPC (35) — never by which port/socket the message arrived
// on, since there is only one. This mirrors /usr/src/open5gs's own SMF
// (READ-ONLY reference): a single s5c-handler.c/s5c-build.c file pair
// handles S5/S8-C, S2a, and S2b together, differentiated by F-TEID
// Interface Type value at the point of parsing, not by separate listeners
// or separate code paths — confirmed by reading that file and
// context.c's own TS 29.274 §7.2.1 citation (see AccessType's doc comment
// in internal/smf/session for the exact quoted text that citation
// contains, which is also this fix-up's second half — see below).
//
// This also matches real PGW behavior the user confirmed operating
// directly (Cisco StarOS, open5gs): S5/S8-C, S2a, and S2b are not
// separate protocol stacks, they are one GTPv2-C engine with per-interface
// enable/disable and peer-type differentiation.
//
// # The collision-key fix (the other half of this fix-up)
//
// TS 29.274 Rel-15 §7.2.1's re-attach/eviction collision key is
// [IMSI, EPS Bearer ID, Interface type] (quoted in full in
// internal/smf/session.AccessType's doc comment) — not IMSI alone. A UE
// may legitimately hold simultaneous PDN connections across different
// access types (e.g. S5/S8-C cellular data and S2b VoWiFi voice at the
// same time) without one evicting the other. Stage D Phase 11b's own
// cross-front-end re-attach tests had this backwards — they proved that
// an attach on one access type evicted an existing session for the same
// IMSI on a *different* access type, which this fix-up corrects:
// AccessType became part of session.Manager's key, so eviction only fires
// for a same-access-type collision; different-access-type sessions for the
// same IMSI now correctly coexist. That fix-up still left the EPS Bearer
// ID out of the key, so a UE's second PDN connection on the same access
// type (e.g. "ims" after "internet") evicted the first; the key is now the
// full [IMSI, AccessType, default EBI] triplet — see
// docs/compliance/c1-multi-pdn-collision-key-fix.md.
//
// # What replaced what
//
// internal/smf/s5c, internal/smf/s2b, and internal/smf/s2a (and their
// test suites) are removed — this package supersedes them. The historical
// compliance docs for Phases 1, 2, 5, 6, 7, 8, 8b, 9b, 11, 11b, and 12
// still describe real, accurate history of what was built and audited at
// the time; see docs/compliance/gtpc-consolidation-and-collision-key-
// fix.md for this fix-up's own full spec-review/audit, and the addenda
// added to the historical docs pointing here rather than silently
// rewriting them.
package gtpc

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"vectorcore-upf/internal/gtpv2/ie"
	"vectorcore-upf/internal/gtpv2/message"
	"vectorcore-upf/internal/gtpv2/pco"
	"vectorcore-upf/internal/gtpv2/transport"
	"vectorcore-upf/internal/ipfilter"
	"vectorcore-upf/internal/panicguard"
	pfcpie "vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/smf/attach"
	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/gx"
	"vectorcore-upf/internal/smf/gy"
	"vectorcore-upf/internal/smf/ippool"
	"vectorcore-upf/internal/smf/policy"
	"vectorcore-upf/internal/smf/radius"
	"vectorcore-upf/internal/smf/recovery"
	"vectorcore-upf/internal/smf/s6b"
	"vectorcore-upf/internal/smf/session"
	"vectorcore-upf/internal/smf/teid"
)

// AccessConfig parameterizes this Handler's behavior for one GTPv2-C
// access type. Exactly one AccessConfig per session.AccessType value is
// registered with New; an inbound Create Session Request whose declared
// peer Interface Type does not match any Enabled AccessConfig is rejected
// (Cause=Request Rejected) rather than silently handled with the wrong
// access type's rules.
type AccessConfig struct {
	Type    session.AccessType
	Enabled bool

	// PeerControlIFType is the F-TEID Interface Type value this access
	// type's peer sends in its own Sender F-TEID (instance 0) on Create
	// Session Request — the dispatch key, since every access type now
	// shares one UDP listener (see this package's doc comment).
	PeerControlIFType uint8
	// LocalControlIFType/LocalUserIFType are the F-TEID Interface Type
	// values this SMF sends back in its own PGW F-TEID (response
	// instance 1) and Bearer Context F-TEID (response instance 2).
	LocalControlIFType uint8
	LocalUserIFType    uint8

	// PeerUplinkIFType/FindPeerUplinkByInterfaceType control how this
	// access type's peer's own uplink user-plane F-TEID is located inside
	// the request's Bearer Context. S5/S8-C and S2b use the fixed
	// instance-2 convention (FindPeerUplinkByInterfaceType=false) — TS
	// 29.274's Bearer Context table does not mandate a specific instance
	// for this conceptual IE beyond "the same one used for S5/S8-U,
	// S2a-U, and S2b-U", and this project's real S5/S8-C
	// (vectorcore-sgw) and S2b (vectorcore-ePDG) peers both send instance
	// 2. Our real S2a peer does not: vectorcore-twag's own Create Session
	// Request construction sends its TWAN-U F-TEID at instance 6, not
	// instance 2 (confirmed by reading
	// /usr/src/vectorcore-twag/internal/gtp/gtp.go directly, Stage D
	// Phase 12) — S2a's AccessConfig therefore sets
	// FindPeerUplinkByInterfaceType=true and scans every F-TEID in the
	// Bearer Context for PeerUplinkIFType instead of trusting a fixed
	// instance, mirroring vectorcore-twag's own defensive
	// interface-type-first matching on its response-parsing side.
	PeerUplinkIFType              uint8
	FindPeerUplinkByInterfaceType bool

	// SupportsS6b: whether this access type consults S6b authorization at
	// all (TS 23.402's S2b/S6b and S2a/S6b call flows — S5/S8-C never
	// does, the SGW/MME's own NAS authentication covers that access
	// type). Even when true, actual authorization is further gated
	// per-APN by APN.S6bIMSAuth.
	SupportsS6b bool
	// SupportsPCO/SupportsDedicatedBearers/SupportsAPNRestrictionInResponse/
	// SupportsChargingIDInResponse: S5/S8-C-only features (Stage A Phase
	// 5's PCO baseline, Stage B Phase 8's dedicated bearers, and two
	// Create Session Response IEs) that S2b/S2a have never implemented —
	// a deliberate, still-current scope cut (see
	// docs/compliance/phase11-s2b-s6b.md and phase11b's DEFERRED
	// findings), not something this consolidation changes. Kept as
	// separate named flags (rather than one combined
	// "IsS5S8"-style flag) so a future phase extending any one of these
	// to S2b/S2a independently doesn't need to restructure AccessConfig.
	SupportsPCO                      bool
	SupportsDedicatedBearers         bool
	SupportsAPNRestrictionInResponse bool
	SupportsChargingIDInResponse     bool
}

// S5S8AccessConfig returns the standard S5/S8-C AccessConfig (TS 29.274
// Rel-15 §8.22's Interface Type table: 6=S5/S8 SGW GTP-C, 7=S5/S8 PGW
// GTP-C, 5=S5/S8 PGW GTP-U — see internal/gtpv2/ie.IFTypeS5S8CSGW/CPGW/
// UPGW's own C19 citations, already extracted in Stage A).
func S5S8AccessConfig(enabled bool) AccessConfig {
	return AccessConfig{
		Type: session.AccessTypeS5S8, Enabled: enabled,
		PeerControlIFType:                ie.IFTypeS5S8CSGW,
		LocalControlIFType:               ie.IFTypeS5S8CPGW,
		LocalUserIFType:                  ie.IFTypeS5S8UPGW,
		SupportsS6b:                      false,
		SupportsPCO:                      true,
		SupportsDedicatedBearers:         true,
		SupportsAPNRestrictionInResponse: true,
		SupportsChargingIDInResponse:     true,
	}
}

// S2BAccessConfig returns the standard S2b AccessConfig (TS 29.274 §8.22:
// 32=S2b ePDG GTP-C, 33=S2b PGW GTP-C... — see
// internal/gtpv2/ie.IFTypeS2BePDGGTPC/PGWGTPC/PGWGTPU's C19 citations,
// Stage D Phase 11).
func S2BAccessConfig(enabled bool) AccessConfig {
	return AccessConfig{
		Type: session.AccessTypeS2B, Enabled: enabled,
		PeerControlIFType:  ie.IFTypeS2BePDGGTPC,
		LocalControlIFType: ie.IFTypeS2BPGWGTPC,
		LocalUserIFType:    ie.IFTypeS2BPGWGTPU,
		SupportsS6b:        true,
		// TS 29.274 Table 7.2.1-2... Create Session Response Bearer
		// Context: "Charging Id | CO | This IE shall be included on the
		// S2a/S2b interface for ... Attach with GTP on S2b, UE initiated
		// Connectivity to Additional PDN with GTP on S2b, Handover to
		// Untrusted Non-3GPP IP Access with GTP on S2b ..." (audit M-2:
		// TS 23.402 §8.6.2.1 C.1 returns the Charging Id previously used
		// on the 3GPP access).
		SupportsChargingIDInResponse: true,
	}
}

// S2AAccessConfig returns the standard S2a AccessConfig (TS 29.274 §8.22:
// 34=S2a TWAN GTP-U, 35=S2a TWAN GTP-C, 36=S2a PGW GTP-C, 37=S2a PGW
// GTP-U — see internal/gtpv2/ie.IFTypeS2ATWANGTPC/PGWGTPC/PGWGTPU's C19
// citations, Stage D Phase 12; cross-checked byte-for-byte against
// vectorcore-twag's own internal/gtp/gtpv2_ie.go). FindPeerUplinkByInterfaceType
// is true — see AccessConfig's own doc comment on that field for why.
func S2AAccessConfig(enabled bool) AccessConfig {
	return AccessConfig{
		Type: session.AccessTypeS2A, Enabled: enabled,
		PeerControlIFType:             ie.IFTypeS2ATWANGTPC,
		LocalControlIFType:            ie.IFTypeS2APGWGTPC,
		LocalUserIFType:               ie.IFTypeS2APGWGTPU,
		PeerUplinkIFType:              ie.IFTypeS2ATWANGTPU,
		FindPeerUplinkByInterfaceType: true,
		SupportsS6b:                   true,
	}
}

// APN is one configured APN profile's runtime state, shared by every
// access type — the union of what internal/smf/{s5c,s2b,s2a}.APN used to
// carry separately (they were always projections of the same underlying
// internal/config/smf.APNConfig entry). Which fields actually take effect
// for a given session depends on the resolved AccessConfig's Supports*
// flags (e.g. DNS/MTU/PCSCF are only ever read when SupportsPCO is true),
// not on which fields this struct happens to have — see
// handleCreateSession.
type APN struct {
	Name            string
	Pool            *ippool.Pool
	NetworkInstance string
	DNS             []netip.Addr
	MTU             uint16
	PCSCF           []netip.Addr
	S6bIMSAuth      bool
	// Policy is this APN's always-on local marking/enrichment config
	// (DSCP-by-QCI, header enrichment) — see policy.Rule's doc comment.
	Policy policy.Rule
	// FallbackPolicy is this APN's named local_policy entry, or nil if the
	// APN set no fallback_local_policy — see policy.FallbackPolicy's doc
	// comment. Only consulted by attach.Establish when Gx CCR-I fails.
	FallbackPolicy *policy.FallbackPolicy

	ChargingEnabled         bool
	InitialVolumeQuotaBytes uint64
	ChargingRadiusEnabled   bool
	// FinalUnitAllowFilters (audit C-4) is the APN's
	// charging.final_unit_allow_filters, parsed.
	FinalUnitAllowFilters []ipfilter.Rule

	// Pool6/DNSv6/PCSCFv6 (Stage E Phase 13) are this APN's IPv6
	// equivalents — see internal/config/smf.APNConfig's doc comments.
	// Pool6 == nil means this APN accepts PDN Type IPv4 only.
	Pool6   *ippool.Pool6
	DNSv6   []netip.Addr
	PCSCFv6 []netip.Addr
}

// Handler is the SMF's single, shared GTPv2-C server — see this package's
// doc comment.
type Handler struct {
	log       *slog.Logger
	sessions  *session.Manager
	apns      map[string]*APN
	ctrlTEIDs *teid.Allocator
	dataplane dataplane.Provisioner
	controlIP netip.Addr
	recoveryC *recovery.Counter
	s6b       *s6b.Client // nil if S6b authorization is disabled for this deployment

	// chargingID reuses teid.Allocator purely as a collision-free non-zero
	// uint32 generator for the Charging Id IE (TS 29.274 Rel-15 §8.29,
	// S5/S8-C only, see AccessConfig.SupportsChargingIDInResponse) and, for
	// every access type, RADIUS's Acct-Session-Id source
	// (radius.AccountingParams.ChargingID).
	chargingID *teid.Allocator

	// accessConfigs/byPeerIFType: the registered AccessConfigs (one per
	// enabled — or explicitly disabled, for a clear rejection rather than
	// silent unrecognized-peer handling — access type) and the derived
	// index from a peer's declared Sender F-TEID Interface Type to which
	// AccessConfig applies. Built once in New, read-only thereafter (no
	// mutex needed).
	accessConfigs map[session.AccessType]AccessConfig
	byPeerIFType  map[uint8]session.AccessType

	gxMu     sync.Mutex
	gxClient *gx.Client

	gyMu       sync.Mutex
	gyClient   *gy.Client
	gyFallback string

	// Audit C-4: online charging state per PDN connection (credit.go).
	creditMu     sync.Mutex
	credits      map[uint64]*creditState
	finalUnitCfg FinalUnitConfig

	radiusMu     sync.Mutex
	radiusClient *radius.Client

	connMu sync.Mutex
	conn   *transport.Conn // nil until SetConn is called (needed for RAR-triggered dedicated bearer async sends)

	// peers is every GTPv2-C peer's remote Restart counter and path state
	// (audit H-1, see peers.go).
	peers *peerTable
}

// New creates a Handler. apns must be non-empty (config validation already
// enforces this). accessConfigs should normally be
// []AccessConfig{S5S8AccessConfig(...), S2BAccessConfig(...),
// S2AAccessConfig(...)} — every session.AccessType should be represented,
// Enabled or not, so an inbound request for a disabled access type is
// cleanly rejected rather than falling through unmatched.
func New(sessions *session.Manager, ctrlTEIDs *teid.Allocator, apns map[string]*APN, controlIP netip.Addr, rc *recovery.Counter, dp dataplane.Provisioner, s6bClient *s6b.Client, accessConfigs []AccessConfig, log *slog.Logger) *Handler {
	h := &Handler{
		log:           log,
		sessions:      sessions,
		apns:          apns,
		ctrlTEIDs:     ctrlTEIDs,
		dataplane:     dp,
		controlIP:     controlIP,
		recoveryC:     rc,
		s6b:           s6bClient,
		chargingID:    teid.NewAllocator(),
		peers:         newPeerTable(),
		accessConfigs: make(map[session.AccessType]AccessConfig, len(accessConfigs)),
		byPeerIFType:  make(map[uint8]session.AccessType, len(accessConfigs)),
	}
	for _, cfg := range accessConfigs {
		h.accessConfigs[cfg.Type] = cfg
		if cfg.Enabled {
			h.byPeerIFType[cfg.PeerControlIFType] = cfg.Type
		}
	}
	return h
}

// SetGxClient installs c, or nil to disable Gx. There is no fallback
// parameter: a Gx CCR-I failure always rejects the Create Session (see
// internal/smf/attach.Params.GxClient's doc comment for why).
func (h *Handler) SetGxClient(c *gx.Client) {
	h.gxMu.Lock()
	h.gxClient = c
	h.gxMu.Unlock()
}

func (h *Handler) gx() *gx.Client {
	h.gxMu.Lock()
	defer h.gxMu.Unlock()
	return h.gxClient
}

func (h *Handler) SetGyClient(c *gy.Client, fallback string) {
	h.gyMu.Lock()
	h.gyClient, h.gyFallback = c, fallback
	h.gyMu.Unlock()
}

// radiusStartWait bounds how long a release waits for Accounting-Start
// before sending Accounting-Stop (audit M-4). A local value, longer than a
// RADIUS exchange with its retries.
const radiusStartWait = 30 * time.Second

func radiusStartedChan(enabled bool) chan struct{} {
	if !enabled {
		return nil
	}
	return make(chan struct{})
}

// ChargingIDsInUse returns how many Charging IDs are allocated — one per
// live PDN connection (audit M-7; tests and OAM).
func (h *Handler) ChargingIDsInUse() int { return h.chargingID.Len() }

func (h *Handler) gy() (*gy.Client, string) {
	h.gyMu.Lock()
	defer h.gyMu.Unlock()
	return h.gyClient, h.gyFallback
}

func (h *Handler) SetRadiusClient(c *radius.Client) {
	h.radiusMu.Lock()
	h.radiusClient = c
	h.radiusMu.Unlock()
}

func (h *Handler) radius() *radius.Client {
	h.radiusMu.Lock()
	defer h.radiusMu.Unlock()
	return h.radiusClient
}

// SetConn installs this Handler's own reference to the shared
// transport.Conn (needed because a PCRF-initiated RAR arrives with no
// live inbound GTPv2-C request to source a *transport.Conn/*net.UDPAddr
// pair from — see HandleReAuth). Must be called after New and before
// conn.Serve begins accepting live traffic.
func (h *Handler) SetConn(conn *transport.Conn) {
	h.connMu.Lock()
	h.conn = conn
	h.connMu.Unlock()
}

func (h *Handler) conn_() *transport.Conn {
	h.connMu.Lock()
	defer h.connMu.Unlock()
	return h.conn
}

// peerAddr builds a session's peer S5/S8-C-style control address for an
// asynchronously-originated request (RAR has no live inbound request to
// source an addr from), from the session's SGW control F-TEID (read via
// session.Manager.SGWControl — a Modify Bearer Request can relocate it,
// audit M-1). Uses the F-TEID's IPv4 (the peer's control-plane address
// regardless of access type — the field is reused across all three, see
// session.Session.SGWControlFTEID's doc comment) plus GTPv2-C's
// well-known port 2123 — the port every real peer this project
// interoperates with (vectorcore-sgw, vectorcore-ePDG, vectorcore-twag)
// sends from/to.
func peerAddr(f session.FTEID) *net.UDPAddr {
	return &net.UDPAddr{IP: f.IPv4.AsSlice(), Port: peerPort}
}

// peerPort is the GTPv2-C port: TS 29.274 Rel-15 §4.2.1.1 "The UDP
// Destination Port number for GTPv2 Initial messages shall be 2123. It is
// the registered port number for GTP-C."
const peerPort = 2123

// HandleReAuth implements gx.RARHandler: the RAR's Charging-Rule-Install
// and -Remove change the session's PCC rules, and its command-level
// APN-AMBR (TS 29.212 §4.5.5.7) the APN-AMBR to apply; the bearer binding
// run (bearer_binding.go, audit M-3/M-15) then signals the changes in the
// background. See internal/smf/gx's hard PCEF-only scope boundary doc
// comment for why the RAA must be returned promptly (this function never
// blocks on a GTPv2-C round trip). A rule's own MBR is a per-SDF limit, not
// the APN-AMBR, and is no longer applied as one (audit M-3).
func (h *Handler) HandleReAuth(gxSessionID string, r gx.ReAuth) uint32 {
	sess, ok := h.sessions.GetByGxSessionID(gxSessionID)
	if !ok {
		h.log.Warn("gx: RAR for unknown Gx session", "gx_session_id", gxSessionID)
		return 5002 // RFC 6733 §7.1.3: DIAMETER_UNKNOWN_SESSION_ID
	}
	changed := h.sessions.UpdatePCCRules(sess, r.Install, r.RemoveNames)
	if r.APNAMBR != nil && h.sessions.WantAPNAMBR(sess, *r.APNAMBR) {
		changed = true
	}
	if changed {
		h.bindBearers(sess)
	}
	h.log.Info("gx: RAR processed", "imsi", sess.IMSI, "installed_rules", len(r.Install), "removed_rules", len(r.RemoveNames), "apn_ambr", r.APNAMBR != nil)
	return 2001
}

// Sessions exposes the shared session manager for observability.
func (h *Handler) Sessions() *session.Manager { return h.sessions }

// Handle dispatches an inbound GTPv2-C request arriving on the shared
// listener, from any access type.
func (h *Handler) Handle(conn *transport.Conn, addr *net.UDPAddr, hdr message.Header, raw []byte) {
	// Audit H-1: every request from a peer is liveness evidence and may
	// carry its Restart counter (TS 23.007 §18).
	h.observePeer(addr, raw)
	switch hdr.MessageType {
	case message.MsgTypeEchoRequest:
		h.handleEcho(conn, addr, hdr, raw)
	case message.MsgTypeCreateSessionRequest:
		h.handleCreateSession(conn, addr, hdr, raw)
	case message.MsgTypeModifyBearerRequest:
		h.handleModifyBearer(conn, addr, hdr, raw)
	case message.MsgTypeDeleteSessionRequest:
		h.handleDeleteSession(conn, addr, hdr, raw)
	default:
		h.log.Warn("GTPv2-C: unhandled message type", "from", addr, "msg_type", hdr.MessageType)
	}
}

// handleEcho answers inbound Echo Request per TS 29.274 §7.1.1/§7.1.2 —
// identical regardless of peer/access type (Recovery IE only), so no
// access-type resolution is needed.
func (h *Handler) handleEcho(conn *transport.Conn, addr *net.UDPAddr, hdr message.Header, raw []byte) {
	_, ies, err := message.Parse(raw)
	if err != nil {
		h.log.Warn("GTPv2-C: failed to parse Echo Request", "from", addr, "error", err)
		return
	}
	req := message.ParseEchoRequest(hdr, ies)
	resp, err := message.MarshalEchoResponse(req, h.recoveryC.Value())
	if err != nil {
		h.log.Warn("GTPv2-C: failed to marshal Echo Response", "to", addr, "error", err)
		return
	}
	if err := conn.Reply(addr, resp); err != nil {
		h.log.Warn("GTPv2-C: failed to send Echo Response", "to", addr, "error", err)
	}
}

func (h *Handler) recovery() *ie.IE { return ie.NewRecovery(h.recoveryC.Value()) }

// buildResponsePCO implements Stage A Phase 5's PCO baseline (DNS, IPv4
// MTU, P-CSCF IPv4), per TS 24.008 §10.5.6.3.1 — S5/S8-C only
// (AccessConfig.SupportsPCO). See internal/smf/s5c's original doc comment
// (preserved in docs/compliance/phase5-pco-baseline.md) for the full
// citation trail; behavior unchanged by this consolidation.
func (h *Handler) buildResponsePCO(apn *APN, reqPCO *ie.IE) *ie.IE {
	if reqPCO == nil {
		return nil
	}
	raw, err := reqPCO.PCOValue()
	if err != nil {
		return nil
	}
	reqContainer, err := pco.Parse(raw)
	if err != nil {
		h.log.Warn("GTPv2-C: malformed PCO in Create Session Request, omitting PCO from response", "error", err)
		return nil
	}

	resp := &pco.Container{ConfigProtocol: pco.ConfigProtocolPPP}
	if reqContainer.Has(pco.IDDNSServerIPv4Request) {
		for _, d := range apn.DNS {
			a4 := d.As4()
			resp.Entries = append(resp.Entries, pco.NewDNSServerIPv4(a4))
		}
	}
	if reqContainer.Has(pco.IDIPv4LinkMTURequest) && apn.MTU != 0 {
		resp.Entries = append(resp.Entries, pco.NewIPv4LinkMTU(apn.MTU))
	}
	if reqContainer.Has(pco.IDPCSCFIPv4Request) {
		for _, p := range apn.PCSCF {
			a4 := p.As4()
			resp.Entries = append(resp.Entries, pco.NewPCSCFIPv4(a4))
		}
	}
	if reqContainer.Has(pco.IDDNSServerIPv6Request) {
		for _, d := range apn.DNSv6 {
			a16 := d.As16()
			resp.Entries = append(resp.Entries, pco.NewDNSServerIPv6(a16))
		}
	}
	if reqContainer.Has(pco.IDPCSCFIPv6Request) {
		for _, p := range apn.PCSCFv6 {
			a16 := p.As16()
			resp.Entries = append(resp.Entries, pco.NewPCSCFIPv6(a16))
		}
	}

	if len(resp.Entries) == 0 {
		return nil
	}
	return ie.NewPCO(resp.Marshal())
}

// resolveAccessType reads the peer's declared Interface Type from its
// Sender F-TEID (instance 0, already validated present by
// ParseCreateSessionRequest) and looks up which enabled AccessConfig it
// belongs to. Returns (cfg, false) if the Interface Type is unrecognized
// or belongs to a disabled access type.
func (h *Handler) resolveAccessType(peerIFType uint8) (AccessConfig, bool) {
	at, ok := h.byPeerIFType[peerIFType]
	if !ok {
		return AccessConfig{}, false
	}
	cfg, ok := h.accessConfigs[at]
	return cfg, ok && cfg.Enabled
}

// findPeerUplinkFTEID scans children for an F-TEID IE whose Interface
// Type is wantIFType, regardless of grouped-IE instance number — see
// AccessConfig.FindPeerUplinkByInterfaceType's doc comment for why this
// is needed for S2a specifically.
func findPeerUplinkFTEID(children []*ie.IE, wantIFType uint8) (dataplane.FTEID, bool) {
	for _, f := range ie.FindAll(children, ie.TypeFTEID) {
		v, err := f.FTEIDValue()
		if err != nil {
			continue
		}
		if v.IntfType == wantIFType {
			return dataplane.FTEID{TEID: v.TEID, IPv4: v.IPv4}, true
		}
	}
	return dataplane.FTEID{}, false
}

// handleCreateSession implements Create Session Request/Response per TS
// 29.274 Rel-15 §7.2.1/§7.2.2, for whichever access type the peer's
// declared Sender F-TEID Interface Type resolves to.
func (h *Handler) handleCreateSession(conn *transport.Conn, addr *net.UDPAddr, hdr message.Header, raw []byte) {
	_, ies, err := message.Parse(raw)
	if err != nil {
		h.log.Warn("GTPv2-C: failed to parse Create Session Request", "from", addr, "error", err)
		h.rejectParseError(conn, addr, hdr, err)
		return
	}
	req, err := message.ParseCreateSessionRequest(hdr, ies)
	if err != nil {
		var missing *message.MissingIEError
		if errors.As(err, &missing) {
			h.log.Warn("GTPv2-C: Create Session Request missing a mandatory IE", "from", addr, "ie_type", missing.IEType)
			h.rejectRequest(conn, addr, hdr, ies, ie.CauseMandatoryIEMissing, &ie.IE{Type: missing.IEType})
			return
		}
		h.log.Warn("GTPv2-C: failed to decode Create Session Request", "from", addr, "error", err)
		h.rejectRequest(conn, addr, hdr, ies, ie.CauseMandatoryIEIncorrect, nil)
		return
	}

	peerF, ferr := req.FTEID.FTEIDValue() // validated non-nil in ParseCreateSessionRequest
	if ferr != nil {
		h.log.Warn("GTPv2-C: Create Session Request has malformed Sender F-TEID", "from", addr, "error", ferr)
		h.rejectRequest(conn, addr, hdr, ies, ie.CauseMandatoryIEIncorrect, req.FTEID)
		return
	}
	cfg, ok := h.resolveAccessType(peerF.IntfType)
	if !ok {
		h.log.Info("GTPv2-C: Create Session Request rejected — unrecognized or disabled peer Interface Type", "from", addr, "interface_type", peerF.IntfType)
		h.respondCreateSessionReject(conn, addr, req, ie.CauseRequestRejected)
		return
	}
	logPrefix := cfg.Type.String()

	// Audit M-5, TS 29.274 §7.7.7/§7.7.8: a malformed mandatory IE is
	// answered, with the offending IE, never silently dropped.
	imsi, err := req.IMSI.IMSIValue()
	if err != nil {
		h.log.Warn(logPrefix+": Create Session Request has malformed IMSI", "from", addr, "error", err)
		h.rejectRequest(conn, addr, hdr, ies, ie.CauseMandatoryIEIncorrect, req.IMSI)
		return
	}
	apnName, err := req.APN.APNValue()
	if err != nil {
		h.log.Warn(logPrefix+": Create Session Request has malformed APN", "from", addr, "imsi", imsi, "error", err)
		h.rejectRequest(conn, addr, hdr, ies, ie.CauseMandatoryIEIncorrect, req.APN)
		return
	}
	pdnType, err := req.PDNType.PDNTypeValue()
	if err != nil {
		h.log.Warn(logPrefix+": Create Session Request has malformed PDN Type", "from", addr, "imsi", imsi, "error", err)
		cause := ie.CauseMandatoryIEIncorrect
		if len(req.PDNType.Value) < 1 {
			// Table 8.1-1: "99 | PDN Type | Extendable / 8.34 | 1" —
			// shorter than its fixed octet (§7.7.7).
			cause = ie.CauseInvalidLength
		}
		h.rejectRequest(conn, addr, hdr, ies, cause, req.PDNType)
		return
	}

	apn, ok := h.apns[apnName]
	if !ok {
		h.log.Info(logPrefix+": Create Session Request rejected — unknown APN", "from", addr, "imsi", imsi, "apn", apnName)
		h.respondCreateSessionReject(conn, addr, req, ie.CauseMissingOrUnknownAPN)
		return
	}
	// Per TS 23.401 §5.3.1.1's operator-policy-driven PDN type restriction
	// mechanism: IPv4 is always accepted; IPv6/IPv4v6 (Stage E Phase 13)
	// are accepted only when this APN has an IPv6Pool configured (Table
	// 8.34-1/8.14-1's full value set is IPv4=1/IPv6=2/IPv4v6=3/Non-IP=4 —
	// Non-IP stays rejected regardless, this project has no PDN
	// connectivity model for it).
	switch pdnType {
	case ie.PDNTypeIPv4:
	case ie.PDNTypeIPv6, ie.PDNTypeIPv4v6:
		if apn.Pool6 == nil {
			h.log.Info(logPrefix+": Create Session Request rejected — IPv6 PDN type but APN has no ipv6_pool", "from", addr, "imsi", imsi, "apn", apnName, "pdn_type", pdnType)
			h.respondCreateSessionReject(conn, addr, req, ie.CausePreferredPDNTypeNotSupported)
			return
		}
	default:
		h.log.Info(logPrefix+": Create Session Request rejected — unsupported PDN type", "from", addr, "imsi", imsi, "pdn_type", pdnType)
		h.respondCreateSessionReject(conn, addr, req, ie.CausePreferredPDNTypeNotSupported)
		return
	}

	// Bearer Context EBI — presence validated by ParseCreateSessionRequest
	// (Table 7.2.1-2: EBI is M); needed here, ahead of any resource
	// allocation, because it is part of the collision key below.
	ebi, ok := createSessionEBI(req)
	if !ok {
		h.log.Warn(logPrefix+": Create Session Request has malformed Bearer Context EBI", "from", addr, "imsi", imsi)
		h.rejectRequest(conn, addr, hdr, ies, ie.CauseMandatoryIEIncorrect, &ie.IE{Type: ie.TypeBearerContext})
		return
	}

	qos, peerUplinkFTEID, cause, berr := createSessionBearer(req, cfg)
	if berr != nil {
		h.log.Warn(logPrefix+": Create Session Request has a bad Bearer Context", "from", addr, "imsi", imsi, "error", berr)
		h.respondCreateSessionReject(conn, addr, req, cause)
		return
	}

	// Rule C8: re-attach collision, per TS 29.274 §7.2.1's
	// [IMSI, EPS Bearer ID, Interface type] triplet: "the PGW should
	// delete: - the existing PDN connection context, if the Create Session
	// Request collides with the default bearer of an existing PDN
	// connection context; - the existing dedicated bearer context, if the
	// Create Session Request collides with a dedicated bearer of an
	// existing PDN connection context." A session for the same IMSI with a
	// different EBI (another APN) or on a different AccessType is
	// untouched. See docs/compliance/c1-multi-pdn-collision-key-fix.md.
	useS6b := cfg.SupportsS6b && h.s6b != nil && apn.S6bIMSAuth
	if old, dedicated := h.sessions.Collision(imsi, cfg.Type, ebi); old != nil {
		if dedicated {
			h.log.Info(logPrefix+": Create Session EBI collides with a dedicated bearer — removing that bearer only", "imsi", imsi, "ebi", ebi, "pdn_ebi", old.DefaultEBI)
			h.releaseCollidedBearer(old, ebi)
		} else if h.sessions.Remove(old) {
			// Audit M-4: the old session's teardown (C8/C13: PFCP state
			// included) runs in the background; it is already out of the
			// tables, so the new attach does not collide with it.
			h.log.Info(logPrefix+": re-attach — tearing down prior session", "imsi", imsi, "ebi", ebi)
			h.releaseReattachedSession(old, useS6b)
		}
	}

	// Audit M-2: a handover between 3GPP and non-3GPP access moves the UE's
	// existing PDN connection for this APN instead of creating a second
	// one. TS 29.274 §8.12: HI "shall indicate a UE handover attach" (S5/S8)
	// / "a UE handover from 3GPP access to Untrusted Non-3GPP Access and UE
	// requested IP address preservation" (S2b).
	hi, hiErr := req.Indication.IndicationHIValue()
	if hiErr != nil {
		h.log.Warn(logPrefix+": Create Session Request has a malformed Indication IE — handled as no handover", "from", addr, "imsi", imsi, "error", hiErr)
	}
	if hi {
		if src := h.sessions.FindHandoverSource(imsi, apnName, cfg.Type); src != nil {
			h.handoverCreateSession(conn, addr, req, cfg, apn, src, ebi, peerF, qos, peerUplinkFTEID)
			return
		}
		// TS 23.402 §8.2.1.1 step 8: "If the UE had disconnected from the
		// default PDN before handover then the PDN GW executes a PCEF
		// initiated IP CAN Session Establishment procedures" — i.e. an
		// ordinary attach.
		h.log.Info(logPrefix+": Create Session with Handover Indication but no PDN connection for this APN on another access — handled as an initial attach", "imsi", imsi, "apn", apnName)
	}

	// S6b authorization (TS 29.273 §9.2.2.2.1) — S2b/S2a only
	// (AccessConfig.SupportsS6b), further gated per-APN by S6bIMSAuth.
	var s6bSessionID string
	stored := false
	if useS6b {
		aaRes, aaErr := h.s6b.SendAAR(context.Background(), s6b.AARParams{IMSI: imsi, APN: apnName})
		if aaErr != nil || aaRes == nil || !aaRes.Authorized {
			h.log.Warn(logPrefix+": S6b authorization failed", "imsi", imsi, "apn", apnName, "error", aaErr)
			h.respondCreateSessionReject(conn, addr, req, ie.CauseUserAuthenticationFailed)
			return
		}
		s6bSessionID = aaRes.SessionID
		// Audit M-6, RFC 6733 §8.4: "The access device also MUST issue an
		// STR for a session that was authorized but never actually
		// started." Every return from here until the session is stored —
		// and a panic — ends the authorization.
		defer func() {
			if !stored {
				h.abandonS6bAuthorization(logPrefix, imsi, s6bSessionID)
			}
		}()
	}

	var ueIP netip.Addr
	var ueIPv6Prefix netip.Prefix
	if pdnType == ie.PDNTypeIPv4 || pdnType == ie.PDNTypeIPv4v6 {
		var err error
		ueIP, err = apn.Pool.Allocate()
		if err != nil {
			h.log.Warn(logPrefix+": Create Session Request rejected — IPv4 pool exhausted", "from", addr, "imsi", imsi, "apn", apnName, "error", err)
			h.respondCreateSessionReject(conn, addr, req, ie.CauseAllDynamicAddressesOccupied)
			return
		}
	}
	if pdnType == ie.PDNTypeIPv6 || pdnType == ie.PDNTypeIPv4v6 {
		var err error
		ueIPv6Prefix, err = apn.Pool6.Allocate()
		if err != nil {
			h.log.Warn(logPrefix+": Create Session Request rejected — IPv6 pool exhausted", "from", addr, "imsi", imsi, "apn", apnName, "error", err)
			if ueIP.IsValid() {
				apn.Pool.Release(ueIP)
			}
			h.respondCreateSessionReject(conn, addr, req, ie.CauseAllDynamicAddressesOccupied)
			return
		}
	}
	ueIPv6 := ueIPv6Prefix.Addr() // zero Addr if ueIPv6Prefix invalid — netip.Prefix{}.Addr() is the zero Addr
	// release rolls back whichever of the IPv4/IPv6 allocations above
	// actually happened — every subsequent error path in this function
	// calls this instead of releasing only apn.Pool directly (Stage E
	// Phase 13: a v4-only rollback would leak an allocated IPv6 prefix).
	release := func() {
		if ueIP.IsValid() {
			apn.Pool.Release(ueIP)
		}
		if ueIPv6Prefix.IsValid() {
			apn.Pool6.Release(ueIPv6Prefix)
		}
	}
	localTEID, err := h.ctrlTEIDs.Alloc()
	if err != nil {
		h.log.Error(logPrefix+": control TEID allocation failed", "from", addr, "imsi", imsi, "error", err)
		release()
		h.respondCreateSessionReject(conn, addr, req, ie.CauseSystemFailure)
		return
	}

	gxClient := h.gx()
	gyClient, gyFallback := h.gy()
	chargingID, err := h.chargingID.Alloc()
	if err != nil {
		h.log.Error(logPrefix+": charging ID allocation failed", "from", addr, "imsi", imsi, "error", err)
		h.ctrlTEIDs.Free(localTEID)
		release()
		h.respondCreateSessionReject(conn, addr, req, ie.CauseSystemFailure)
		return
	}
	// Stage F Phase 14: extracted here (rather than only at sess.MSISDN
	// construction below) so attach.Establish can resolve this APN's
	// header-enrichment value (internal/smf/policy.SourceAttributeMSISDN)
	// before provisioning the uplink FAR that carries it.
	var msisdn string
	if req.MSISDN != nil {
		msisdn, _ = req.MSISDN.MSISDNValue()
	}
	result, estErr := attach.Establish(context.Background(), attach.Params{
		IMSI: imsi, APNName: apnName, UEIP: ueIP, UEIPv6: ueIPv6, EBI: ebi, MSISDN: msisdn, IPCANType: ipCanType(cfg.Type),
		SubscribedAPNAMBR:       subscribedAPNAMBR(req),
		PeerQoS:                 attach.PeerQoS{PCI: qos.PCI, PVI: qos.PVI, PL: qos.PL, QCI: qos.QCI, MBRUL: qos.MBRUL, MBRDL: qos.MBRDL, GBRUL: qos.GBRUL, GBRDL: qos.GBRDL},
		Policy:                  apn.Policy,
		FallbackPolicy:          apn.FallbackPolicy,
		NetworkInstance:         apn.NetworkInstance,
		UplinkFTEID:             peerUplinkFTEID,
		ChargingEnabled:         apn.ChargingEnabled,
		InitialVolumeQuotaBytes: apn.InitialVolumeQuotaBytes,
		GxClient:                gxClient,
		GyClient:                gyClient, GyFallback: gyFallback,
		Provisioner: h.dataplane, Log: h.log, LogPrefix: logPrefix,
	})
	if estErr != nil {
		cause := ie.CauseSystemFailure
		if f, ok := estErr.(*attach.Failure); ok {
			cause = f.Cause
		}
		h.log.Warn(logPrefix+": session establishment failed", "from", addr, "imsi", imsi, "error", estErr)
		release()
		h.ctrlTEIDs.Free(localTEID)
		h.chargingID.Free(chargingID) // audit M-7
		h.respondCreateSessionReject(conn, addr, req, cause)
		return
	}
	provisioned := result.Provisioned

	sess := &session.Session{
		IMSI: imsi, AccessType: cfg.Type,
		APN:             apnName,
		PDNType:         pdnType,
		UEIP:            ueIP,
		UEIPv6:          ueIPv6,
		UEIPv6Prefix:    ueIPv6Prefix,
		DefaultEBI:      ebi,
		BearerQoS:       session.BearerQoS{PCI: qos.PCI, PVI: qos.PVI, PL: qos.PL, QCI: qos.QCI, MBRUL: qos.MBRUL, MBRDL: qos.MBRDL, GBRUL: qos.GBRUL, GBRDL: qos.GBRDL},
		SGWControlFTEID: session.FTEID{TEID: peerF.TEID, IPv4: peerF.IPv4},
		SMFControlTEID:  localTEID,
		UPFProvisioned:  provisioned,
		ChargingID:      chargingID,
		GxSessionID:     result.GxSessionID,
		GySessionID:     result.GySessionID,
		// CCR-I used CC-Request-Number 0; the first CCR-U uses 1.
		GyCCRequestNumber: 1,
		RadiusStarted:     radiusStartedChan(apn.ChargingRadiusEnabled),
		S6bSessionID:      s6bSessionID,
		EstablishedAt:     time.Now(),
	}
	sess.MSISDN = msisdn
	sess.SetInitialAPNAMBR(result.APNAMBR)
	if req.MEI != nil {
		sess.MEI, _ = req.MEI.MEIValue()
	}
	if peerUplinkFTEID.TEID != 0 {
		sess.SGWUserPlaneFTEID = session.FTEID{TEID: peerUplinkFTEID.TEID, IPv4: peerUplinkFTEID.IPv4}
	}

	if err := h.sessions.Put(sess); err != nil {
		// C8 already deleted any same-access-type prior session above, so
		// this should be unreachable; treat as a system failure rather
		// than panicking, and roll back every resource just allocated.
		h.log.Error(logPrefix+": session Put failed unexpectedly", "imsi", imsi, "error", err)
		attach.TerminateOnPutFailure(context.Background(), attach.Params{IMSI: imsi, EBI: ebi, Provisioner: h.dataplane, GxClient: gxClient, GyClient: gyClient}, result)
		h.ctrlTEIDs.Free(localTEID)
		h.chargingID.Free(chargingID) // audit M-7
		release()
		h.respondCreateSessionReject(conn, addr, req, ie.CauseSystemFailure)
		return
	}
	stored = true
	// Audit M-15: the CCA-I's PCC rules (or, Gx having failed, the local
	// policy's dedicated bearer) are the session's, for the bearer
	// binding run after the response.
	pcc := result.GxRules
	if result.FallbackDedicatedBearer != nil {
		pcc = append(pcc, result.FallbackDedicatedBearer.Rule(localPolicyRuleName))
	}
	h.sessions.UpdatePCCRules(sess, pcc, nil)
	if apn.ChargingRadiusEnabled {
		// Audit M-4: Accounting-Start in the background, not before the
		// response — TS 29.061 §16.3.1 makes waiting for the Accounting
		// Response an option ("may wait"), and a RADIUS failure never
		// rejects the attach here.
		started := sess.RadiusStarted
		panicguard.Go(h.log, "RADIUS Accounting-Start", func() {
			defer close(started)
			attach.SendRadiusStart(context.Background(), h.radius(), h.log, logPrefix, chargingID, imsi, apnName, ueIP)
		})
	}
	h.initCredit(sess, result)

	bcEntries := []*ie.IE{
		ie.NewEBI(ebi),
		ie.NewCause(ie.CauseRequestAccepted, 0, 0, 0, nil),
		ie.NewFTEID(2, cfg.LocalUserIFType, provisioned.FTEID.TEID, provisioned.FTEID.IPv4),
	}
	if cfg.SupportsChargingIDInResponse {
		bcEntries = append(bcEntries, ie.NewChargingID(chargingID))
	}
	var paa *ie.IE
	switch pdnType {
	case ie.PDNTypeIPv6:
		paa = ie.NewPAAIPv6(ueIPv6Prefix)
	case ie.PDNTypeIPv4v6:
		paa = ie.NewPAAIPv4v6(ueIPv6Prefix, ueIP)
	default:
		paa = ie.NewPAA(ie.PDNTypeIPv4, ueIP)
	}
	respParams := message.CreateSessionResponseParams{
		PGWFTEID:      ie.NewFTEID(1, cfg.LocalControlIFType, localTEID, h.controlIP),
		PAA:           paa,
		BearerContext: ie.NewBearerContext(0, bcEntries...),
		Recovery:      h.recovery(),
	}
	if cfg.SupportsAPNRestrictionInResponse {
		respParams.APNRestriction = ie.NewAPNRestriction(0) // least restrictive
	}
	if cfg.SupportsPCO {
		respParams.PCO = h.buildResponsePCO(apn, req.PCO)
	}
	if a := result.APNAMBR; a != nil && result.APNAMBRByPCRF {
		// Table 7.2.2-1: "It shall be included on the S5/S8, S4/S11 and
		// S2a/S2b interfaces if the received APN-AMBR has been modified by
		// the PCRF." (audit M-3)
		respParams.APNAMBR = ie.NewAMBR(clampKbps(a.UL), clampKbps(a.DL))
	}
	resp, err := message.MarshalCreateSessionResponse(req, ie.CauseRequestAccepted, respParams)
	if err != nil {
		h.log.Error(logPrefix+": failed to marshal Create Session Response", "imsi", imsi, "error", err)
		return
	}
	if err := conn.Reply(addr, resp); err != nil {
		h.log.Warn(logPrefix+": failed to send Create Session Response", "to", addr, "imsi", imsi, "error", err)
		return
	}
	h.log.Info(logPrefix+": Create Session — accepted",
		"imsi", imsi, "apn", apnName, "ue_ip", ueIP,
		"peer_teid", peerF.TEID, "smf_teid", localTEID, "ebi", ebi)

	// Audit M-15: bind the session's PCC rules to dedicated bearers (S5/S8
	// only; AccessConfig.SupportsDedicatedBearers), after the response as
	// TS 23.401 §5.3.2.1 step 23 + §5.4.1 order it.
	if len(pcc) > 0 {
		h.bindBearers(sess)
	}
}

// localPolicyRuleName names the PCC rule an APN's fallback_local_policy
// dedicated bearer becomes when Gx CCR-I failed (no PCRF can remove it).
const localPolicyRuleName = "local-policy-dedicated-bearer"

// subscribedAPNAMBR reads the Create Session Request's APN-AMBR (TS 29.274
// Table 7.2.1-1, instance 0), nil if absent or malformed (C: never
// rejected for absence; §7.7.8: a malformed C IE is treated as absent).
func subscribedAPNAMBR(req *message.CreateSessionRequest) *policy.AMBR {
	if req.AMBR == nil {
		return nil
	}
	ul, dl, err := req.AMBR.AMBRValue()
	if err != nil {
		return nil
	}
	return &policy.AMBR{UL: uint64(ul), DL: uint64(dl)}
}

// releaseCollidedBearer handles a Create Session Request whose EBI is a
// dedicated bearer's (TS 29.274 §7.2.1: "the existing dedicated bearer
// context, if the Create Session Request collides with a dedicated bearer
// of an existing PDN connection context"): the bearer is released locally,
// without a Delete Bearer Request (the peer's new request says it is
// gone), and its rules are marked failed so the binding run does not set
// it up again until the PCRF changes them.
func (h *Handler) releaseCollidedBearer(sess *session.Session, ebi uint8) {
	b, ok := h.sessions.DedicatedBearer(sess, ebi)
	if !ok {
		return
	}
	h.releaseBearerLocal(sess, ebi)
	h.sessions.FailRules(sess, ruleNames(boundRules(b))...)
}

// abandonS6bAuthorization ends an S6b authorization whose Create Session
// failed before the session was stored (audit M-6, RFC 6733 §8.4). The
// STR runs in the background so the reject is not delayed (audit M-4).
func (h *Handler) abandonS6bAuthorization(logPrefix, imsi, s6bSessionID string) {
	h.log.Info(logPrefix+": Create Session failed after S6b authorization — terminating the S6b session", "imsi", imsi, "s6b_session_id", s6bSessionID)
	panicguard.Go(h.log, "S6b STR for an abandoned authorization", func() {
		h.s6b.SendSTR(context.Background(), s6bSessionID)
	})
}

// createSessionBearer returns the first Bearer Context's Bearer QoS and the
// peer's own uplink user-plane F-TEID (zero if absent; C per TS 29.274
// Table 7.2.1-2 — needed before dataplane provisioning so the downlink
// FAR's Outer Header Creation can point at it immediately), or the cause
// to reject the request with. Bearer QoS is mandatory for every access
// type (internal/smf/attach's PCC resolution needs a real QCI/MBR to
// operate on; every real peer this project interoperates with —
// vectorcore-sgw, vectorcore-ePDG, vectorcore-twag — always sends it).
func createSessionBearer(req *message.CreateSessionRequest, cfg AccessConfig) (ie.BearerQoS, dataplane.FTEID, uint8, error) {
	if len(req.BearerContexts) == 0 {
		return ie.BearerQoS{}, dataplane.FTEID{}, ie.CauseMandatoryIEMissing, errors.New("no Bearer Context")
	}
	children, err := req.BearerContexts[0].ChildIEs()
	if err != nil {
		return ie.BearerQoS{}, dataplane.FTEID{}, ie.CauseMandatoryIEIncorrect, err
	}
	if ie.FindFirst(children, ie.TypeEBI) == nil {
		return ie.BearerQoS{}, dataplane.FTEID{}, ie.CauseMandatoryIEMissing, errors.New("no EBI")
	}
	qosIE := ie.FindFirst(children, ie.TypeBearerQoS)
	if qosIE == nil {
		return ie.BearerQoS{}, dataplane.FTEID{}, ie.CauseMandatoryIEMissing, errors.New("no Bearer QoS")
	}
	qos, err := qosIE.BearerQoSValue()
	if err != nil {
		return ie.BearerQoS{}, dataplane.FTEID{}, ie.CauseMandatoryIEIncorrect, fmt.Errorf("malformed Bearer QoS: %w", err)
	}
	var peerUplinkFTEID dataplane.FTEID
	if cfg.FindPeerUplinkByInterfaceType {
		peerUplinkFTEID, _ = findPeerUplinkFTEID(children, cfg.PeerUplinkIFType)
	} else if f := ie.FindInstance(children, ie.TypeFTEID, 2); f != nil {
		if v, ferr := f.FTEIDValue(); ferr == nil {
			peerUplinkFTEID = dataplane.FTEID{TEID: v.TEID, IPv4: v.IPv4}
		}
	}
	return qos, peerUplinkFTEID, 0, nil
}

// createSessionEBI returns the EBI of a Create Session Request's first
// Bearer Context. ParseCreateSessionRequest already guarantees the EBI IE
// is present (Table 7.2.1-1/7.2.1-2: Bearer Contexts to be created M, EBI
// M), so false here means a present-but-malformed value.
func createSessionEBI(req *message.CreateSessionRequest) (uint8, bool) {
	children, err := req.BearerContexts[0].ChildIEs()
	if err != nil {
		return 0, false
	}
	ebiIE := ie.FindFirst(children, ie.TypeEBI)
	if ebiIE == nil {
		return 0, false
	}
	ebi, err := ebiIE.EBIValue()
	return ebi, err == nil
}

func (h *Handler) respondCreateSessionReject(conn *transport.Conn, addr *net.UDPAddr, req *message.CreateSessionRequest, cause uint8) {
	resp, err := message.MarshalCreateSessionResponse(req, cause, message.CreateSessionResponseParams{Recovery: h.recovery()})
	if err != nil {
		h.log.Error("GTPv2-C: failed to marshal Create Session reject", "error", err)
		return
	}
	if err := conn.Reply(addr, resp); err != nil {
		h.log.Warn("GTPv2-C: failed to send Create Session reject", "to", addr, "error", err)
	}
}

// rejectRequest answers a request with a protocol error (TS 29.274 §7.7,
// audit M-5): the response type for hdr's request, the request's sequence
// number, and a Cause carrying the offending IE's type and instance when
// one is known (§8.4 Figure 8.4-1: "Only Type and Instance fields of the
// offending IE that caused the rejection have a meaning"). Header TEID
// (§5.5.2: "the node should look up the remote peer's TEID ... As an
// implementation option, the node may not look up the remote peer's TEID
// and set the GTPv2-C header TEID to zero"): for a Create Session Request,
// its Sender F-TEID's TEID when it can be read; for a request addressed to
// a session, that session's peer TEID; else 0. The cause is never "Context
// not found" here, as §5.5.2 requires with TEID 0.
func (h *Handler) rejectRequest(conn *transport.Conn, addr *net.UDPAddr, hdr message.Header, ies []*ie.IE, cause uint8, offending *ie.IE) {
	respType, ok := message.ResponseTypeFor(hdr.MessageType)
	if !ok {
		return
	}
	var peerTEID uint32
	if hdr.MessageType == message.MsgTypeCreateSessionRequest {
		if f := ie.FindInstance(ies, ie.TypeFTEID, 0); f != nil {
			if v, err := f.FTEIDValue(); err == nil {
				peerTEID = v.TEID
			}
		}
	} else if sess, ok := h.sessions.GetByTEID(hdr.TEID); ok {
		peerTEID = h.sessions.SGWControl(sess).TEID
	}
	resp, err := message.Marshal(message.Header{Version: 2, HasTEID: true, MessageType: respType, TEID: peerTEID, SequenceNumber: hdr.SequenceNumber},
		[]*ie.IE{ie.NewCause(cause, 0, 0, 0, offending)})
	if err != nil {
		h.log.Error("GTPv2-C: failed to marshal protocol-error response", "msg_type", respType, "error", err)
		return
	}
	if err := conn.Reply(addr, resp); err != nil {
		h.log.Warn("GTPv2-C: failed to send protocol-error response", "to", addr, "error", err)
	}
}

// rejectParseError answers a request whose IEs could not be parsed. An IE
// whose Length runs past the message is TS 29.274 §7.7.7's "Invalid
// length" "together with the type and instance of the offending IE"; any
// other unparsable body is reported the same way without an offending IE.
func (h *Handler) rejectParseError(conn *transport.Conn, addr *net.UDPAddr, hdr message.Header, err error) {
	var bad *ie.InvalidLengthError
	var offending *ie.IE
	if errors.As(err, &bad) {
		offending = &ie.IE{Type: bad.Type, Instance: bad.Instance}
	}
	h.rejectRequest(conn, addr, hdr, nil, ie.CauseInvalidLength, offending)
}

// releaseSession frees every resource a Session holds: local IP/TEID/PFCP
// resources, plus Gx/Gy CCR-T, S6b STR, and RADIUS Accounting-Stop —
// access-type-agnostic (every field it reads is a plain session fact, not
// gated by AccessConfig, except that S6bSessionID/GxSessionID/GySessionID
// are naturally empty when a given session's access type never used that
// integration).
func (h *Handler) releaseSession(sess *session.Session) {
	h.releaseSessionWith(sess, true)
}

// releaseSessionLocal is releaseSession without any PFCP request, for a
// session whose UPF state is already gone (audit H-1: the UPF restarted
// or dropped this SMF's association). The CCR-T then reports no final
// usage: the UPF's unreported usage was lost with it.
func (h *Handler) releaseSessionLocal(sess *session.Session) {
	h.releaseSessionWith(sess, false)
}

func (h *Handler) releaseSessionWith(sess *session.Session, upf bool) {
	if h.releaseSessionLocalState(sess, upf) {
		h.releaseSessionRemote(sess, upf, true)
	}
}

// releaseSessionAsync is releaseSession for a caller that answers a
// request (audit M-4): the local resources (addresses, control TEID,
// Charging ID, credit state) are freed now — a re-attach that follows at
// once may need the address — and the requests to the UPF, PCRF, OCS, AAA
// server and RADIUS server run in the background.
func (h *Handler) releaseSessionAsync(sess *session.Session, what string) {
	if h.releaseSessionLocalState(sess, true) {
		panicguard.Go(h.log, what, func() { h.releaseSessionRemote(sess, true, true) })
	}
}

// releaseReattachedSession releases a session evicted by a re-attach
// collision (rule C8), in the background like releaseSessionAsync —
// except its S6b STR when this request is about to send an AAR (audit
// M-6). TS 29.274 §7.2.1 deletes the existing PDN connection "Before
// creating the new session", and an STR reaching the AAA server after the
// new AAR can undo the new authorization at an AAA server that keeps one
// S6b session per UE (vectorcore-aaa, peer issue AAA-1). The deletion
// itself never depends on the new request succeeding.
func (h *Handler) releaseReattachedSession(old *session.Session, aarFollows bool) {
	if !aarFollows || old.S6bSessionID == "" || h.s6b == nil {
		h.releaseSessionAsync(old, "re-attach release")
		return
	}
	if !h.releaseSessionLocalState(old, true) {
		return
	}
	h.s6b.SendSTR(context.Background(), old.S6bSessionID)
	panicguard.Go(h.log, "re-attach release", func() { h.releaseSessionRemote(old, true, false) })
}

// releaseSessionLocalState frees the session's local resources and
// reports whether the remote part (releaseSessionRemote) is still to do.
// A handed-over access leg's release is all done here.
func (h *Handler) releaseSessionLocalState(sess *session.Session, upf bool) bool {
	// Audit M-2: after a handover the PDN connection's resources belong to
	// the session on the new access; this one owns only its access leg.
	if h.sessions.HandedOver(sess) {
		if upf {
			h.releaseAccessLeg(sess)
		} else {
			h.ctrlTEIDs.Free(sess.SMFControlTEID)
		}
		return false
	}
	// Both address families, mirroring handleCreateSession's own failure
	// rollback (its release closure): an IPv6/IPv4v6 session's /64 must go
	// back to Pool6 — TS 23.401 Rel-15 §5.3.1.2.2 "it is the PDN GW
	// responsibility to allocate and release the IPv6 prefix". Pool6's
	// round-robin cursor also satisfies that clause's "should not assign
	// that IPv6 prefix to other user immediately".
	if apn, ok := h.apns[sess.APN]; ok {
		if sess.UEIP.IsValid() {
			apn.Pool.Release(sess.UEIP)
		}
		if sess.UEIPv6Prefix.IsValid() && apn.Pool6 != nil {
			apn.Pool6.Release(sess.UEIPv6Prefix)
		}
	}
	h.ctrlTEIDs.Free(sess.SMFControlTEID)
	// Audit M-7: the Charging ID belongs to the PDN connection (TS 32.251
	// §5.1.3: the "EPS default bearer charging identifier" lasts
	// "throughout the lifetime of this PDN connection" and "is
	// maintained" across a 3GPP/non-3GPP handover), so it is freed here,
	// on the full release, and never with a handed-over access leg
	// (above).
	h.chargingID.Free(sess.ChargingID)
	// Audit M-15: each dedicated bearer's own Charging ID (TS 32.251
	// §5.1.3); its UPF rules go with the PFCP session.
	for _, b := range h.sessions.DedicatedBearers(sess) {
		h.chargingID.Free(b.ChargingID)
	}
	h.dropCredit(sess.UPFProvisioned.CPSEID)
	return true
}

// releaseSessionRemote is the release's requests to other nodes: PFCP
// deletion (or, with no UPF state left, Forget), Gx/Gy CCR-T, S6b STR
// (unless str is false: releaseReattachedSession sent it already), RADIUS
// Accounting-Stop.
func (h *Handler) releaseSessionRemote(sess *session.Session, upf, str bool) {
	// Release returns the UPF's final usage since its last usage report
	// (PFCP Session Deletion Response Usage Reports, TS 29.244 Rel-15
	// §5.2.2.3.1) — exactly what the CCR-T below must report as used.
	var finalUsage dataplane.Usage
	if upf {
		finalUsage = h.dataplane.Release(context.Background(), dataplane.SessionRef{IMSI: sess.IMSI, EBI: sess.DefaultEBI}, sess.UPFProvisioned)
	} else {
		// Audit M-8: the UPF lost the session, so its CP SEID is free.
		h.dataplane.Forget(sess.UPFProvisioned)
	}
	if sess.GxSessionID != "" {
		if gxClient := h.gx(); gxClient != nil {
			gxClient.SendCCRT(context.Background(), sess.GxSessionID)
		}
	}
	if sess.GySessionID != "" {
		if gyClient, _ := h.gy(); gyClient != nil {
			gyClient.SendCCRT(context.Background(), sess.GySessionID, h.sessions.NextGyCCRequestNumber(sess), finalUsage.TotalBytes)
		}
	}
	if str && sess.S6bSessionID != "" && h.s6b != nil {
		h.s6b.SendSTR(context.Background(), sess.S6bSessionID)
	}
	if apn, ok := h.apns[sess.APN]; ok && apn.ChargingRadiusEnabled {
		if sess.RadiusStarted != nil {
			// Start before Stop (audit M-4); bounded, as Start is.
			select {
			case <-sess.RadiusStarted:
			case <-time.After(radiusStartWait):
			}
		}
		if rc := h.radius(); rc != nil {
			var seconds uint32
			if !sess.EstablishedAt.IsZero() {
				if d := time.Since(sess.EstablishedAt); d > 0 {
					seconds = uint32(d.Seconds())
				}
			}
			err := rc.SendStop(context.Background(), radius.StopParams{
				AccountingParams: radius.AccountingParams{
					ChargingID: sess.ChargingID, IMSI: sess.IMSI, APN: sess.APN, UEIP: sess.UEIP,
				},
				SessionSeconds: seconds,
				TerminateCause: 1, // "User Request" (RFC 2866 §5.10) — the closest fit this project's teardown paths have
			})
			if err != nil {
				h.log.Warn(sess.AccessType.String()+": RADIUS Accounting-Stop failed", "imsi", sess.IMSI, "error", err)
			}
		}
	}
}

// HandleUsageReports implements pfcpclient.ReportHandler: a PFCP Session
// Report Request's Usage Reports for the session whose CP-SEID is cpSEID.
// Each report's Volume Measurement is usage since the UPF's previous
// report (TS 29.244 Rel-15 §5.2.2.3.1), so it is exactly the Used-Service-
// Unit of the CCR-U it triggers. The UPF has already stopped forwarding if
// the report coincides with Volume Quota exhaustion (§5.2.2.2.1); the
// URR's quota is then re-armed (threshold and quota together, see
// dataplane.Provisioner.RenewVolumeQuota) as follows:
//   - no Gy session (Gy disabled, or CCR-I failed with gy.fallback
//     "static"): the APN's local initial_volume_quota_bytes, every time —
//     a local quota paces usage reporting and never blocks a subscriber
//     (operator decision, docs/compliance/charging-usage-reporting-fixes.md);
//   - Gy CCA-U with a Granted-Service-Unit: that grant;
//   - Gy CCA-U failing (Result-Code not 2001, e.g. 4012 CREDIT_LIMIT_
//     REACHED) or granting nothing: not re-armed, so traffic stays stopped
//     — TS 29.244 Annex C.2.1.1 step 10: the CP function "terminates the
//     service (e.g. by preventing the traffic of the corresponding SDF to
//     further pass on in the UP function)";
//   - the OCS unreachable: gy.fallback decides — "static" re-arms the
//     local quota, "reject" leaves traffic stopped.
func (h *Handler) HandleUsageReports(cpSEID uint64, reports []*pfcpie.IE) {
	sess, ok := h.sessions.GetByCPSEID(cpSEID)
	if !ok {
		h.log.Warn("PFCP: Usage Report for unrecognized CP SEID", "cp_seid", cpSEID)
		return
	}
	apn := h.apns[sess.APN]
	for _, ur := range reports {
		children, err := ur.Children()
		if err != nil {
			h.log.Warn("PFCP: Usage Report malformed", "cp_seid", cpSEID, "imsi", sess.IMSI, "error", err)
			continue
		}
		idIE := pfcpie.Find(children, pfcpie.TypeURRID)
		if idIE == nil {
			h.log.Warn("PFCP: Usage Report missing URR ID", "cp_seid", cpSEID, "imsi", sess.IMSI)
			continue
		}
		urrID, err := idIE.URRIDValue()
		if err != nil {
			h.log.Warn("PFCP: Usage Report has malformed URR ID", "cp_seid", cpSEID, "imsi", sess.IMSI, "error", err)
			continue
		}
		var usedBytes uint64
		if vmIE := pfcpie.Find(children, pfcpie.TypeVolumeMeasurement); vmIE != nil {
			if vol, err := vmIE.VolumeMeasurementValue(); err == nil {
				usedBytes = vol.Total
			}
		}
		h.log.Info("PFCP: Usage Report received", "cp_seid", cpSEID, "imsi", sess.IMSI, "urr_id", urrID, "used_bytes", usedBytes)

		// RADIUS Interim-Update (Stage C Phase 10c), independent of Gy.
		if apn != nil && apn.ChargingRadiusEnabled {
			if rc := h.radius(); rc != nil {
				if err := rc.SendInterimUpdate(context.Background(), radius.AccountingParams{
					ChargingID: sess.ChargingID, IMSI: sess.IMSI, APN: sess.APN, UEIP: sess.UEIP,
				}); err != nil {
					h.log.Warn("RADIUS: Accounting-Interim-Update failed", "imsi", sess.IMSI, "error", err)
				}
			}
		}

		if gyClient, _ := h.gy(); gyClient != nil && sess.GySessionID != "" {
			h.handleOnlineReport(sess, apn, urrID, usedBytes)
			continue
		}
		quota, ok := h.nextVolumeQuota(sess, apn, usedBytes)
		if !ok {
			continue
		}
		if err := h.dataplane.RenewVolumeQuota(context.Background(), sess.UPFProvisioned.SEID, urrID, quota); err != nil {
			h.log.Warn("PFCP: URR quota renewal failed", "imsi", sess.IMSI, "urr_id", urrID, "error", err)
		}
	}
}

// handleOnlineReport handles a usage report of an online-charged PDN
// connection (audit C-4, see credit.go): ignored while a REDIRECT or
// RESTRICT_ACCESS restriction is in effect (the UPF's zero-quota report);
// the end of a final grant; or an ordinary CCR-U/CCA-U quota renewal.
func (h *Handler) handleOnlineReport(sess *session.Session, apn *APN, urrID uint32, usedBytes uint64) {
	cs := h.credit(sess.UPFProvisioned.CPSEID)
	cs.mu.Lock()
	defer cs.mu.Unlock()
	switch {
	case cs.done:
		return
	case cs.restricted:
		h.log.Debug("Gy: usage report during a Final-Unit restriction, nothing to charge", "imsi", sess.IMSI, "used_bytes", usedBytes)
		return
	case cs.final != nil:
		h.handleFinalUnitsUsed(sess, cs, usedBytes)
		return
	}
	gyClient, fallback := h.gy()
	var local uint64
	if apn != nil {
		local = apn.InitialVolumeQuotaBytes
	}
	requested := local
	if requested == 0 {
		requested = usedBytes
	}
	cca, err := gyClient.SendCCRU(context.Background(), gy.CCRUParams{
		GySessionID: sess.GySessionID, CCRequestNumber: h.sessions.NextGyCCRequestNumber(sess),
		UsedTotalOctets: usedBytes, RequestedTotalOctets: requested,
	})
	if err != nil {
		if fallback == "static" && local > 0 {
			h.log.Warn("Gy: CCR-U failed — re-arming the local quota (gy.fallback static)", "imsi", sess.IMSI, "error", err)
			if err := h.dataplane.RenewVolumeQuota(context.Background(), sess.UPFProvisioned.SEID, urrID, local); err != nil {
				h.log.Warn("PFCP: URR quota renewal failed", "imsi", sess.IMSI, "error", err)
			}
			return
		}
		h.log.Warn("Gy: CCR-U failed — quota not renewed, traffic stops at the current quota (gy.fallback reject)", "imsi", sess.IMSI, "error", err)
		return
	}
	h.applyCCAU(sess, cs, urrID, cca)
}

// nextVolumeQuota decides the quota to re-arm after a usage report of
// usedBytes — see HandleUsageReports for the rules. ok=false means do not
// re-arm (traffic stays stopped once the current quota is used up).
func (h *Handler) nextVolumeQuota(sess *session.Session, apn *APN, usedBytes uint64) (quota uint64, ok bool) {
	var local uint64
	if apn != nil {
		local = apn.InitialVolumeQuotaBytes
	}
	gyClient, fallback := h.gy()
	if gyClient == nil || sess.GySessionID == "" {
		return local, local > 0
	}
	requested := local
	if requested == 0 {
		requested = usedBytes
	}
	cca, err := gyClient.SendCCRU(context.Background(), gy.CCRUParams{
		GySessionID: sess.GySessionID, CCRequestNumber: h.sessions.NextGyCCRequestNumber(sess),
		UsedTotalOctets: usedBytes, RequestedTotalOctets: requested,
	})
	if err != nil {
		if fallback == "static" {
			h.log.Warn("Gy: CCR-U failed — re-arming the local quota (gy.fallback static)", "imsi", sess.IMSI, "error", err)
			return local, local > 0
		}
		h.log.Warn("Gy: CCR-U failed — quota not renewed, traffic stops at the current quota (gy.fallback reject)", "imsi", sess.IMSI, "error", err)
		return 0, false
	}
	if cca.ResultCode != 2001 || !cca.HasGrant { // RFC 6733 §7.1.2 DIAMETER_SUCCESS
		h.log.Warn("Gy: CCA-U granted no quota — traffic stops at the current quota", "imsi", sess.IMSI, "result_code", cca.ResultCode, "has_grant", cca.HasGrant)
		return 0, false
	}
	return cca.GrantedTotalOctets, true
}

// handleDeleteSession implements Delete Session Request/Response per TS
// 29.274 Rel-15 §7.2.9.1/§7.2.9.2. The peer addresses this request to our
// own SMFControlTEID, so the session is looked up by header TEID, not by
// any IE content — access-type-agnostic dispatch.
func (h *Handler) handleDeleteSession(conn *transport.Conn, addr *net.UDPAddr, hdr message.Header, raw []byte) {
	_, ies, err := message.Parse(raw)
	if err != nil {
		h.log.Warn("GTPv2-C: failed to parse Delete Session Request", "from", addr, "error", err)
		h.rejectParseError(conn, addr, hdr, err)
		return
	}
	req := message.ParseDeleteSessionRequest(hdr, ies)

	sess, ok := h.sessions.GetByTEID(hdr.TEID)
	cause := ie.CauseRequestAccepted
	var peerTEID uint32
	if !ok {
		cause = ie.CauseContextNotFound
	} else if h.invalidDeletePeer(sess, req, addr) {
		// Audit M-1: from an SGW this PDN connection has been relocated
		// away from. Answer that SGW — its TEID if it gave one, else 0
		// (§5.5.2) — and keep the session.
		cause = ie.CauseInvalidPeer
		if req.FTEID != nil {
			if v, err := req.FTEID.FTEIDValue(); err == nil {
				peerTEID = v.TEID
			}
		}
		ok = false
	} else {
		peerTEID = h.sessions.SGWControl(sess).TEID
	}

	// Remove the session from the tables before sending the response —
	// inbound requests dispatch on a new goroutine per packet, so a fast-
	// following re-attach could otherwise race a same-key Put against a
	// still-pending Delete on this goroutine. Audit M-4: the release itself
	// (PFCP deletion, Gx/Gy CCR-T, S6b STR, RADIUS Stop) runs after the
	// response — TS 23.401 §5.3.8.2.1: "7. The PDN GW acknowledges with
	// Delete Session Response ... 8. The PDN GW employs a PCEF initiated
	// IP-CAN Session Termination Procedure".
	removed := ok && h.sessions.Remove(sess)
	if removed {
		h.releaseSessionAsync(sess, "Delete Session release")
	}

	resp, err := message.MarshalDeleteSessionResponse(req, peerTEID, cause, h.recovery())
	if err != nil {
		h.log.Error("GTPv2-C: failed to marshal Delete Session Response", "error", err)
		return
	}
	if err := conn.Reply(addr, resp); err != nil {
		h.log.Warn("GTPv2-C: failed to send Delete Session Response", "to", addr, "error", err)
		return
	}

	switch {
	case ok:
		h.log.Info("GTPv2-C: Delete Session — accepted", "imsi", sess.IMSI)
	case cause == ie.CauseInvalidPeer:
		h.log.Warn("GTPv2-C: Delete Session from a previous SGW — rejected (Invalid peer)", "imsi", sess.IMSI, "from", addr)
	default:
		h.log.Info("GTPv2-C: Delete Session — unknown session", "header_teid", hdr.TEID)
	}
}
