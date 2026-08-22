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
// session.Manager's primary key is now [IMSI, AccessType] (see that
// package), so eviction only fires for a same-access-type collision;
// different-access-type sessions for the same IMSI now correctly coexist.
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
	"vectorcore-upf/internal/gtpv2/tft"
	"vectorcore-upf/internal/gtpv2/transport"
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
	PCC             policy.Rule

	ChargingEnabled         bool
	InitialVolumeQuotaBytes uint64
	ChargingRadiusEnabled   bool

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

	gxMu       sync.Mutex
	gxClient   *gx.Client
	gxFallback string

	gyMu       sync.Mutex
	gyClient   *gy.Client
	gyFallback string

	radiusMu     sync.Mutex
	radiusClient *radius.Client

	connMu sync.Mutex
	conn   *transport.Conn // nil until SetConn is called (needed for RAR-triggered dedicated bearer async sends)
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

func (h *Handler) SetGxClient(c *gx.Client, fallback string) {
	h.gxMu.Lock()
	h.gxClient, h.gxFallback = c, fallback
	h.gxMu.Unlock()
}

func (h *Handler) gx() (*gx.Client, string) {
	h.gxMu.Lock()
	defer h.gxMu.Unlock()
	return h.gxClient, h.gxFallback
}

func (h *Handler) SetGyClient(c *gy.Client, fallback string) {
	h.gyMu.Lock()
	h.gyClient, h.gyFallback = c, fallback
	h.gyMu.Unlock()
}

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
// source an addr from). Uses sess.SGWControlFTEID's IPv4 (the peer's
// control-plane address regardless of access type — the field is reused
// across all three, see session.Session.SGWControlFTEID's doc comment)
// plus GTPv2-C's well-known port 2123 — the port every real peer this
// project interoperates with (vectorcore-sgw, vectorcore-ePDG,
// vectorcore-twag) sends from/to.
func peerAddr(sess *session.Session) *net.UDPAddr {
	return &net.UDPAddr{IP: sess.SGWControlFTEID.IPv4.AsSlice(), Port: 2123}
}

// HandleReAuth implements gx.RARHandler. Only meaningful for S5/S8-C
// sessions — dedicated bearers are not supported over S2b/S2a
// (AccessConfig.SupportsDedicatedBearers), so an RAR referencing a
// non-S5/S8-C session only ever reaches the default-bearer QoS
// re-provisioning path below, never the dedicated-bearer create/remove
// paths. See internal/smf/gx's hard PCEF-only scope boundary doc comment
// for why the RAA must be returned promptly (this function never blocks
// on a GTPv2-C round trip).
func (h *Handler) HandleReAuth(gxSessionID string, install []policy.DynamicRule, removeNames []string) uint32 {
	sess, ok := h.sessions.GetByGxSessionID(gxSessionID)
	if !ok {
		h.log.Warn("gx: RAR for unknown Gx session", "gx_session_id", gxSessionID)
		return 5002 // RFC 6733 §7.1.3: DIAMETER_UNKNOWN_SESSION_ID
	}
	cfg := h.accessConfigs[sess.AccessType]

	if cfg.SupportsDedicatedBearers {
		currentDB := h.sessions.DedicatedBearer(sess.IMSI, sess.AccessType)
		for _, name := range removeNames {
			if currentDB != nil && currentDB.GxRuleName == name {
				if conn := h.conn_(); conn != nil {
					go func() {
						if err := h.deleteDedicatedBearer(conn, peerAddr(sess), sess); err != nil {
							h.log.Warn("gx: RAR-triggered dedicated bearer removal failed", "imsi", sess.IMSI, "error", err)
						}
					}()
				} else {
					h.log.Warn("gx: RAR requested dedicated bearer removal but no conn installed", "imsi", sess.IMSI)
				}
				break
			}
		}
		if name, dr := dynamicDedicatedBearerRule(install); dr != nil && currentDB == nil {
			if apn, ok := h.apns[sess.APN]; ok {
				if conn := h.conn_(); conn != nil {
					go h.createDedicatedBearer(conn, peerAddr(sess), dr, name, apn.NetworkInstance, sess)
				} else {
					h.log.Warn("gx: RAR requested a new dedicated bearer but no conn installed", "imsi", sess.IMSI)
				}
			} else {
				h.log.Warn("gx: RAR-installed rule needs a dedicated bearer but session's APN is no longer configured", "imsi", sess.IMSI, "apn", sess.APN)
			}
		}
	}

	for _, r := range install {
		if r.NeedsDedicatedBearer() || !r.HasMBR {
			continue
		}
		qos := dataplane.SessionQoS{HasMBR: true, MBRUL: r.MBRULKbps, MBRDL: r.MBRDLKbps}
		if err := h.dataplane.UpdateDefaultBearerQoS(context.Background(), sess.UPFProvisioned.SEID, qos); err != nil {
			h.log.Warn("gx: RAR-driven default bearer QoS re-provisioning failed", "imsi", sess.IMSI, "rule", r.Name, "error", err)
		} else {
			h.log.Info("gx: RAR-driven default bearer QoS re-provisioned", "imsi", sess.IMSI, "rule", r.Name)
		}
		break
	}

	h.log.Info("gx: RAR processed", "imsi", sess.IMSI, "installed_rules", len(install), "removed_rules", len(removeNames))
	return 2001
}

// Sessions exposes the shared session manager for observability.
func (h *Handler) Sessions() *session.Manager { return h.sessions }

// Handle dispatches an inbound GTPv2-C request arriving on the shared
// listener, from any access type.
func (h *Handler) Handle(conn *transport.Conn, addr *net.UDPAddr, hdr message.Header, raw []byte) {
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
		return
	}
	req, err := message.ParseCreateSessionRequest(hdr, ies)
	if err != nil {
		var missing *message.MissingIEError
		if errors.As(err, &missing) {
			h.respondCreateSessionMandatoryIEMissing(conn, addr, hdr, ies, missing.IEType)
			return
		}
		h.log.Warn("GTPv2-C: failed to decode Create Session Request", "from", addr, "error", err)
		return
	}

	peerF, ferr := req.FTEID.FTEIDValue() // validated non-nil in ParseCreateSessionRequest
	if ferr != nil {
		h.log.Warn("GTPv2-C: Create Session Request has malformed Sender F-TEID", "from", addr, "error", ferr)
		h.respondCreateSessionReject(conn, addr, req, ie.CauseMandatoryIEIncorrect)
		return
	}
	cfg, ok := h.resolveAccessType(peerF.IntfType)
	if !ok {
		h.log.Info("GTPv2-C: Create Session Request rejected — unrecognized or disabled peer Interface Type", "from", addr, "interface_type", peerF.IntfType)
		h.respondCreateSessionReject(conn, addr, req, ie.CauseRequestRejected)
		return
	}
	logPrefix := cfg.Type.String()

	imsi, err := req.IMSI.IMSIValue()
	if err != nil {
		h.log.Warn(logPrefix+": Create Session Request has malformed IMSI", "from", addr, "error", err)
		return
	}
	apnName, err := req.APN.APNValue()
	if err != nil {
		h.log.Warn(logPrefix+": Create Session Request has malformed APN", "from", addr, "imsi", imsi, "error", err)
		return
	}
	pdnType, err := req.PDNType.PDNTypeValue()
	if err != nil {
		h.log.Warn(logPrefix+": Create Session Request has malformed PDN Type", "from", addr, "imsi", imsi, "error", err)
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

	// Rule C8: re-attach collision, per TS 29.274 §7.2.1's
	// [IMSI, EPS Bearer ID, Interface type] triplet — only a same-access-
	// type collision evicts; a session for the same IMSI on a different
	// AccessType is untouched. See session.Manager.Put's doc comment and
	// docs/compliance/gtpc-consolidation-and-collision-key-fix.md.
	if old, existed := h.sessions.Delete(imsi, cfg.Type); existed {
		h.log.Info(logPrefix+": re-attach — tearing down prior session", "imsi", imsi)
		h.releaseSession(old)
	}

	// S6b authorization (TS 29.273 §9.2.2.2.1) — S2b/S2a only
	// (AccessConfig.SupportsS6b), further gated per-APN by S6bIMSAuth.
	var s6bSessionID string
	if cfg.SupportsS6b && h.s6b != nil && apn.S6bIMSAuth {
		aaRes, aaErr := h.s6b.SendAAR(context.Background(), s6b.AARParams{IMSI: imsi, APN: apnName})
		if aaErr != nil || aaRes == nil || !aaRes.Authorized {
			h.log.Warn(logPrefix+": S6b authorization failed", "imsi", imsi, "apn", apnName, "error", aaErr)
			h.respondCreateSessionReject(conn, addr, req, ie.CauseUserAuthenticationFailed)
			return
		}
		s6bSessionID = aaRes.SessionID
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

	if len(req.BearerContexts) == 0 {
		h.ctrlTEIDs.Free(localTEID)
		release()
		h.respondCreateSessionReject(conn, addr, req, ie.CauseMandatoryIEMissing)
		return
	}
	children, cerr := req.BearerContexts[0].ChildIEs()
	if cerr != nil {
		h.ctrlTEIDs.Free(localTEID)
		release()
		h.respondCreateSessionReject(conn, addr, req, ie.CauseMandatoryIEIncorrect)
		return
	}
	ebiIE := ie.FindFirst(children, ie.TypeEBI)
	if ebiIE == nil {
		h.ctrlTEIDs.Free(localTEID)
		release()
		h.respondCreateSessionReject(conn, addr, req, ie.CauseMandatoryIEMissing)
		return
	}
	ebi, _ := ebiIE.EBIValue()

	// Bearer QoS — mandatory for every access type (internal/smf/attach's
	// PCC resolution needs a real QCI/MBR to operate on; every real peer
	// this project interoperates with — vectorcore-sgw, vectorcore-ePDG,
	// vectorcore-twag — always sends it).
	qosIE := ie.FindFirst(children, ie.TypeBearerQoS)
	if qosIE == nil {
		h.ctrlTEIDs.Free(localTEID)
		release()
		h.respondCreateSessionReject(conn, addr, req, ie.CauseMandatoryIEMissing)
		return
	}
	qos, err := qosIE.BearerQoSValue()
	if err != nil {
		h.log.Warn(logPrefix+": Create Session Request has malformed Bearer QoS", "from", addr, "imsi", imsi, "error", err)
		h.ctrlTEIDs.Free(localTEID)
		release()
		h.respondCreateSessionReject(conn, addr, req, ie.CauseMandatoryIEIncorrect)
		return
	}

	// Peer's own uplink user-plane F-TEID — needed before dataplane
	// provisioning so the downlink FAR's Outer Header Creation can point
	// at it immediately. C per TS 29.274 Table 7.2.1-2.
	var peerUplinkFTEID dataplane.FTEID
	if cfg.FindPeerUplinkByInterfaceType {
		peerUplinkFTEID, _ = findPeerUplinkFTEID(children, cfg.PeerUplinkIFType)
	} else if f := ie.FindInstance(children, ie.TypeFTEID, 2); f != nil {
		if v, ferr := f.FTEIDValue(); ferr == nil {
			peerUplinkFTEID = dataplane.FTEID{TEID: v.TEID, IPv4: v.IPv4}
		}
	}

	gxClient, gxFallback := h.gx()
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
		IMSI: imsi, APNName: apnName, UEIP: ueIP, UEIPv6: ueIPv6, EBI: ebi, MSISDN: msisdn,
		PeerQoS:                 attach.PeerQoS{PCI: qos.PCI, PVI: qos.PVI, PL: qos.PL, QCI: qos.QCI, MBRUL: qos.MBRUL, MBRDL: qos.MBRDL, GBRUL: qos.GBRUL, GBRDL: qos.GBRDL},
		Policy:                  apn.PCC,
		NetworkInstance:         apn.NetworkInstance,
		UplinkFTEID:             peerUplinkFTEID,
		ChargingEnabled:         apn.ChargingEnabled,
		InitialVolumeQuotaBytes: apn.InitialVolumeQuotaBytes,
		GxClient:                gxClient, GxFallback: gxFallback,
		GyClient: gyClient, GyFallback: gyFallback,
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
		DefaultEBI:      ebi,
		BearerQoS:       session.BearerQoS{PCI: qos.PCI, PVI: qos.PVI, PL: qos.PL, QCI: qos.QCI, MBRUL: qos.MBRUL, MBRDL: qos.MBRDL, GBRUL: qos.GBRUL, GBRDL: qos.GBRDL},
		SGWControlFTEID: session.FTEID{TEID: peerF.TEID, IPv4: peerF.IPv4},
		SMFControlTEID:  localTEID,
		UPFProvisioned:  provisioned,
		ChargingID:      chargingID,
		GxSessionID:     result.GxSessionID,
		GySessionID:     result.GySessionID,
		S6bSessionID:    s6bSessionID,
		EstablishedAt:   time.Now(),
	}
	sess.MSISDN = msisdn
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
		release()
		h.respondCreateSessionReject(conn, addr, req, ie.CauseSystemFailure)
		return
	}
	if apn.ChargingRadiusEnabled {
		attach.SendRadiusStart(context.Background(), h.radius(), h.log, logPrefix, chargingID, imsi, apnName, ueIP)
	}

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

	if !cfg.SupportsDedicatedBearers {
		return
	}
	// Dedicated-bearer trigger — S5/S8-C only. See
	// internal/smf/s5c's original handleCreateSession doc comment
	// (preserved via git history / compliance docs) for the two-trigger
	// ordering rationale (Gx-driven, then static local config).
	if name, dr := dynamicDedicatedBearerRule(result.GxRules); dr != nil {
		h.createDedicatedBearer(conn, addr, dr, name, apn.NetworkInstance, sess)
	} else if apn.PCC.DedicatedBearer != nil {
		h.createDedicatedBearer(conn, addr, apn.PCC.DedicatedBearer, "", apn.NetworkInstance, sess)
	}
}

func dynamicDedicatedBearerRule(rules []policy.DynamicRule) (string, *policy.DedicatedBearerRule) {
	for _, r := range rules {
		if r.NeedsDedicatedBearer() {
			return r.Name, r.ToDedicatedBearerRule()
		}
	}
	return "", nil
}

// createDedicatedBearer implements the SMF-initiated Create Bearer
// Request/Response procedure per TS 29.274 Rel-15 §7.2.3/§7.2.4 — S5/S8-C
// only, since only S5S8AccessConfig has SupportsDedicatedBearers=true, so
// every caller of this method already gated on that.
func (h *Handler) createDedicatedBearer(conn *transport.Conn, addr *net.UDPAddr, rule *policy.DedicatedBearerRule, gxRuleName, networkInstance string, sess *session.Session) {
	ctx := context.Background()

	ourFTEID, err := h.dataplane.ProvisionBearer(ctx, dataplane.DedicatedBearerRef{
		SEID: sess.UPFProvisioned.SEID, UEIP: sess.UEIP,
		NetworkInstance: networkInstance,
		QoS: dataplane.DedicatedBearerQoS{
			HasMBR: rule.MBRULKbps != 0 || rule.MBRDLKbps != 0, MBRUL: rule.MBRULKbps, MBRDL: rule.MBRDLKbps,
			HasGBR: rule.GBRULKbps != 0 || rule.GBRDLKbps != 0, GBRUL: rule.GBRULKbps, GBRDL: rule.GBRDLKbps,
		},
		HasProtocol: rule.HasProtocol, Protocol: rule.Protocol,
		HasRemotePort: rule.HasRemotePort, RemotePort: rule.RemotePort,
	})
	if err != nil {
		h.log.Error("S5/S8-C: dedicated bearer UPF provisioning failed", "imsi", sess.IMSI, "error", err)
		return
	}

	tftBytes, err := tft.Marshal(tft.Filter{
		Direction: rule.Direction, Precedence: 1,
		HasProtocol: rule.HasProtocol, Protocol: rule.Protocol,
		HasRemotePort: rule.HasRemotePort, RemotePort: rule.RemotePort,
	})
	if err != nil {
		h.log.Error("S5/S8-C: dedicated bearer TFT construction failed", "imsi", sess.IMSI, "error", err)
		_ = h.dataplane.ReleaseBearer(ctx, sess.UPFProvisioned.SEID)
		return
	}
	bc := ie.NewBearerContext(0,
		ie.NewEBI(0), // Table 7.2.3-2: M, set to 0 — the MME assigns the actual EBI
		ie.NewBearerTFT(tftBytes),
		ie.NewBearerQoS(rule.PCI, rule.PL, rule.PVI, rule.QCI, rule.MBRULKbps, rule.MBRDLKbps, rule.GBRULKbps, rule.GBRDLKbps),
		ie.NewFTEID(1, ie.IFTypeS5S8UPGW, ourFTEID.TEID, ourFTEID.IPv4),
	)
	seq := conn.AllocSeq()
	raw, err := message.MarshalCreateBearerRequest(sess.SGWControlFTEID.TEID, seq, sess.DefaultEBI, bc)
	if err != nil {
		h.log.Error("S5/S8-C: failed to marshal Create Bearer Request", "imsi", sess.IMSI, "error", err)
		_ = h.dataplane.ReleaseBearer(ctx, sess.UPFProvisioned.SEID)
		return
	}
	udpAddr := &net.UDPAddr{IP: addr.IP, Port: addr.Port}
	respRaw, err := conn.Send(ctx, udpAddr, raw)
	if err != nil {
		h.log.Warn("S5/S8-C: Create Bearer Request failed", "imsi", sess.IMSI, "to", addr, "error", err)
		_ = h.dataplane.ReleaseBearer(ctx, sess.UPFProvisioned.SEID)
		return
	}

	respHdr, respIEs, err := message.Parse(respRaw)
	if err != nil {
		h.log.Warn("S5/S8-C: Create Bearer Response malformed", "imsi", sess.IMSI, "error", err)
		_ = h.dataplane.ReleaseBearer(ctx, sess.UPFProvisioned.SEID)
		return
	}
	cbResp, err := message.ParseCreateBearerResponse(respHdr, respIEs)
	if err != nil {
		h.log.Warn("S5/S8-C: Create Bearer Response invalid", "imsi", sess.IMSI, "error", err)
		_ = h.dataplane.ReleaseBearer(ctx, sess.UPFProvisioned.SEID)
		return
	}
	cause, _ := cbResp.Cause.CauseValue()
	if cause != ie.CauseRequestAccepted || len(cbResp.BearerContexts) == 0 {
		h.log.Info("S5/S8-C: dedicated bearer rejected by SGW", "imsi", sess.IMSI, "cause", cause)
		_ = h.dataplane.ReleaseBearer(ctx, sess.UPFProvisioned.SEID)
		return
	}
	children, err := cbResp.BearerContexts[0].ChildIEs()
	if err != nil {
		h.log.Warn("S5/S8-C: dedicated bearer response context malformed", "imsi", sess.IMSI, "error", err)
		_ = h.dataplane.ReleaseBearer(ctx, sess.UPFProvisioned.SEID)
		return
	}
	newEBI, err := ie.FindFirst(children, ie.TypeEBI).EBIValue()
	if err != nil {
		h.log.Warn("S5/S8-C: dedicated bearer response missing EBI", "imsi", sess.IMSI, "error", err)
		_ = h.dataplane.ReleaseBearer(ctx, sess.UPFProvisioned.SEID)
		return
	}
	bcCause, _ := ie.FindFirst(children, ie.TypeCause).CauseValue()
	if bcCause != ie.CauseRequestAccepted {
		h.log.Info("S5/S8-C: dedicated bearer context rejected", "imsi", sess.IMSI, "cause", bcCause)
		_ = h.dataplane.ReleaseBearer(ctx, sess.UPFProvisioned.SEID)
		return
	}

	if sgwF := ie.FindInstance(children, ie.TypeFTEID, 2); sgwF != nil {
		if f, ferr := sgwF.FTEIDValue(); ferr == nil {
			if err := h.dataplane.UpdateBearerDownlinkPeer(ctx, sess.UPFProvisioned.SEID, dataplane.FTEID{TEID: f.TEID, IPv4: f.IPv4}); err != nil {
				h.log.Warn("S5/S8-C: dedicated bearer downlink FAR upgrade failed", "imsi", sess.IMSI, "error", err)
			}
		}
	}

	db := &session.DedicatedBearer{
		EBI: newEBI, QCI: rule.QCI, PCI: rule.PCI, PVI: rule.PVI, PL: rule.PL,
		GBRUL: rule.GBRULKbps, GBRDL: rule.GBRDLKbps, MBRUL: rule.MBRULKbps, MBRDL: rule.MBRDLKbps,
		UplinkFTEID: session.FTEID{TEID: ourFTEID.TEID, IPv4: ourFTEID.IPv4},
		GxRuleName:  gxRuleName,
	}
	if !h.sessions.SetDedicatedBearer(sess.IMSI, sess.AccessType, db) {
		_ = h.dataplane.ReleaseBearer(ctx, sess.UPFProvisioned.SEID)
		return
	}
	h.log.Info("S5/S8-C: dedicated bearer created", "imsi", sess.IMSI, "ebi", newEBI, "qci", rule.QCI)
}

// deleteDedicatedBearer implements the SMF-initiated Delete Bearer
// Request/Response procedure per TS 29.274 Rel-15 §7.2.9.2/§7.2.10.2 —
// S5/S8-C only, same gating as createDedicatedBearer.
func (h *Handler) deleteDedicatedBearer(conn *transport.Conn, addr *net.UDPAddr, sess *session.Session) error {
	db := h.sessions.DedicatedBearer(sess.IMSI, sess.AccessType)
	if db == nil {
		return fmt.Errorf("gtpc: session %s has no dedicated bearer to delete", sess.IMSI)
	}
	ctx := context.Background()
	seq := conn.AllocSeq()
	raw, err := message.MarshalDeleteBearerRequest(sess.SGWControlFTEID.TEID, seq, db.EBI)
	if err != nil {
		return fmt.Errorf("gtpc: marshal Delete Bearer Request: %w", err)
	}
	udpAddr := &net.UDPAddr{IP: addr.IP, Port: addr.Port}
	respRaw, err := conn.Send(ctx, udpAddr, raw)
	if err != nil {
		return fmt.Errorf("gtpc: send Delete Bearer Request: %w", err)
	}
	respHdr, respIEs, err := message.Parse(respRaw)
	if err != nil {
		return fmt.Errorf("gtpc: parse Delete Bearer Response: %w", err)
	}
	resp, err := message.ParseDeleteBearerResponse(respHdr, respIEs)
	if err != nil {
		return fmt.Errorf("gtpc: invalid Delete Bearer Response: %w", err)
	}
	cause, _ := resp.Cause.CauseValue()
	if cause != ie.CauseRequestAccepted {
		return fmt.Errorf("gtpc: Delete Bearer rejected: cause=%d", cause)
	}
	if err := h.dataplane.ReleaseBearer(ctx, sess.UPFProvisioned.SEID); err != nil {
		h.log.Warn("S5/S8-C: dedicated bearer UPF release failed", "imsi", sess.IMSI, "error", err)
	}
	h.sessions.SetDedicatedBearer(sess.IMSI, sess.AccessType, nil)
	h.log.Info("S5/S8-C: dedicated bearer deleted", "imsi", sess.IMSI, "ebi", db.EBI)
	return nil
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

// respondCreateSessionMandatoryIEMissing handles the case where
// ParseCreateSessionRequest itself failed (a message-level mandatory IE,
// e.g. Sender F-TEID, is absent) — there is no *CreateSessionRequest to
// build a normal response from, and no Sender F-TEID to resolve an access
// type from either, so this response is access-type-agnostic (matching
// every peer's own expectation: TS 29.274 §7.7.1's note governs this
// regardless of interface). Per that note: "the node may not look up the
// remote peer's TEID and set the GTPv2-C header TEID to zero in the
// response message. However in this case, the cause code shall not be set
// to Context not found" — TEID=0 is used when the Sender F-TEID itself is
// what's missing; otherwise it is extracted directly from the raw IEs.
func (h *Handler) respondCreateSessionMandatoryIEMissing(conn *transport.Conn, addr *net.UDPAddr, hdr message.Header, ies []*ie.IE, missingType uint8) {
	var peerTEID uint32
	if f := ie.FindInstance(ies, ie.TypeFTEID, 0); f != nil {
		if v, err := f.FTEIDValue(); err == nil {
			peerTEID = v.TEID
		}
	}
	respHdr := message.Header{
		Version:        2,
		HasTEID:        true,
		MessageType:    message.MsgTypeCreateSessionResponse,
		TEID:           peerTEID,
		SequenceNumber: hdr.SequenceNumber,
	}
	cause := ie.NewCause(ie.CauseMandatoryIEMissing, 0, 0, 0, &ie.IE{Type: missingType})
	resp, err := message.Marshal(respHdr, []*ie.IE{cause})
	if err != nil {
		h.log.Error("GTPv2-C: failed to marshal Create Session mandatory-IE-missing response", "error", err)
		return
	}
	if err := conn.Reply(addr, resp); err != nil {
		h.log.Warn("GTPv2-C: failed to send Create Session mandatory-IE-missing response", "to", addr, "error", err)
	}
}

// releaseSession frees every resource a Session holds: local IP/TEID/PFCP
// resources, plus Gx/Gy CCR-T, S6b STR, and RADIUS Accounting-Stop —
// access-type-agnostic (every field it reads is a plain session fact, not
// gated by AccessConfig, except that S6bSessionID/GxSessionID/GySessionID
// are naturally empty when a given session's access type never used that
// integration).
func (h *Handler) releaseSession(sess *session.Session) {
	if apn, ok := h.apns[sess.APN]; ok {
		apn.Pool.Release(sess.UEIP)
	}
	h.ctrlTEIDs.Free(sess.SMFControlTEID)
	h.dataplane.Release(context.Background(), dataplane.SessionRef{IMSI: sess.IMSI, EBI: sess.DefaultEBI}, sess.UPFProvisioned)
	if sess.GxSessionID != "" {
		if gxClient, _ := h.gx(); gxClient != nil {
			gxClient.SendCCRT(context.Background(), sess.GxSessionID)
		}
	}
	if sess.GySessionID != "" {
		if gyClient, _ := h.gy(); gyClient != nil {
			gyClient.SendCCRT(context.Background(), sess.GySessionID, sess.GyCCRequestNumber, sess.GyLastReportedUsageBytes)
		}
	}
	if sess.S6bSessionID != "" && h.s6b != nil {
		h.s6b.SendSTR(context.Background(), sess.S6bSessionID)
	}
	if apn, ok := h.apns[sess.APN]; ok && apn.ChargingRadiusEnabled {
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

// handleModifyBearer implements Modify Bearer Request/Response per TS
// 29.274 Rel-15 §7.2.7/§7.2.8 — looked up by header TEID (the session's
// own stored access type governs nothing about this response's shape),
// so this needs no AccessConfig at all. In practice only S5/S8-C peers
// send Modify Bearer (S2b/S2a's non-3GPP mobility model has no GTP-based
// handover-driven bearer modification the way 3GPP inter-SGW handover
// does), but a stray Modify Bearer for a non-S5/S8-C session's TEID is
// handled correctly (Context Not Found if unknown, reaffirmed if known)
// regardless.
func (h *Handler) handleModifyBearer(conn *transport.Conn, addr *net.UDPAddr, hdr message.Header, raw []byte) {
	_, ies, err := message.Parse(raw)
	if err != nil {
		h.log.Warn("GTPv2-C: failed to parse Modify Bearer Request", "from", addr, "error", err)
		return
	}
	req := message.ParseModifyBearerRequest(hdr, ies)

	sess, ok := h.sessions.GetByTEID(hdr.TEID)
	cause := ie.CauseRequestAccepted
	var peerTEID uint32
	if !ok {
		cause = ie.CauseContextNotFound
	} else {
		peerTEID = sess.SGWControlFTEID.TEID
	}

	resp, err := message.MarshalModifyBearerResponse(req, peerTEID, cause, h.recovery())
	if err != nil {
		h.log.Error("GTPv2-C: failed to marshal Modify Bearer Response", "error", err)
		return
	}
	if err := conn.Reply(addr, resp); err != nil {
		h.log.Warn("GTPv2-C: failed to send Modify Bearer Response", "to", addr, "error", err)
		return
	}
	if ok {
		h.log.Info("GTPv2-C: Modify Bearer — accepted", "imsi", sess.IMSI)
	} else {
		h.log.Info("GTPv2-C: Modify Bearer — unknown session", "header_teid", hdr.TEID)
	}
}

// handleDeleteSession implements Delete Session Request/Response per TS
// 29.274 Rel-15 §7.2.9.1/§7.2.9.2. The peer addresses this request to our
// own SMFControlTEID, so the session is looked up by header TEID, not by
// any IE content — access-type-agnostic dispatch.
func (h *Handler) handleDeleteSession(conn *transport.Conn, addr *net.UDPAddr, hdr message.Header, raw []byte) {
	_, ies, err := message.Parse(raw)
	if err != nil {
		h.log.Warn("GTPv2-C: failed to parse Delete Session Request", "from", addr, "error", err)
		return
	}
	req := message.ParseDeleteSessionRequest(hdr, ies)

	sess, ok := h.sessions.GetByTEID(hdr.TEID)
	cause := ie.CauseRequestAccepted
	var peerTEID uint32
	if !ok {
		cause = ie.CauseContextNotFound
	} else {
		peerTEID = sess.SGWControlFTEID.TEID
	}

	// Release local state before sending the response, not after —
	// inbound requests dispatch on a new goroutine per packet, so a fast-
	// following re-attach could otherwise race a same-key Put against a
	// still-pending Delete on this goroutine.
	if ok {
		h.sessions.Delete(sess.IMSI, sess.AccessType)
		h.releaseSession(sess)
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

	if ok {
		h.log.Info("GTPv2-C: Delete Session — accepted", "imsi", sess.IMSI)
	} else {
		h.log.Info("GTPv2-C: Delete Session — unknown session", "header_teid", hdr.TEID)
	}
}
