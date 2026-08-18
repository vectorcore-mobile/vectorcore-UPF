// Package s5c implements the SMF's S5/S8-C server-side handler: Echo
// Request/Response (Stage A Phase 1) and the Create/Modify/Delete Session
// procedures (Stage A Phase 2), per TS 29.274 Rel-15 §7.1/§7.2.1/§7.2.2/
// §7.2.7/§7.2.8/§7.2.9.1/§7.2.9.2. See
// docs/compliance/phase2-s5s8c-session-lifecycle.md.
package s5c

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"

	"vectorcore-upf/internal/gtpv2/ie"
	"vectorcore-upf/internal/gtpv2/message"
	"vectorcore-upf/internal/gtpv2/pco"
	"vectorcore-upf/internal/gtpv2/transport"
	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/ippool"
	"vectorcore-upf/internal/smf/recovery"
	"vectorcore-upf/internal/smf/session"
	"vectorcore-upf/internal/smf/teid"
)

// APN is one configured APN profile's runtime state (its IPv4 pool).
type APN struct {
	Name string
	Pool *ippool.Pool
	// NetworkInstance is this APN's PFCP Network Instance identifier (TS
	// 29.244 Rel-15 §8.2.4), sent to the UPF on the uplink FAR so it can
	// resolve the correct local SGi interface. Defaults to Name — see
	// internal/config/smf.
	NetworkInstance string
	// DNS is this APN's DNS server IPv4 addresses (primary first),
	// offered in the response PCO container when requested (Stage A
	// Phase 5, TS 24.008 §10.5.6.3.1 container 0x000D). May be empty.
	DNS []netip.Addr
	// MTU is this APN's IPv4 link MTU in octets, offered in the response
	// PCO container when requested (Stage A Phase 5, TS 24.008
	// §10.5.6.3.1 container 0x0010). 0 means "not offered".
	MTU uint16
}

// Handler is the SMF's S5/S8-C server-side handler.
type Handler struct {
	log       *slog.Logger
	sessions  *session.Manager
	apns      map[string]*APN
	ctrlTEIDs *teid.Allocator
	dataplane dataplane.Provisioner
	controlIP netip.Addr
	recoveryC *recovery.Counter
	// chargingID reuses teid.Allocator purely as a collision-free
	// non-zero uint32 generator for the Charging Id IE (TS 29.274 Rel-15
	// §8.29) — charging IDs are never freed back to it since they're not
	// a scarce resource requiring reuse, unlike TEIDs.
	chargingID *teid.Allocator
}

// New creates a Handler. apns must be non-empty (config validation already
// enforces this — see internal/config/smf).
func New(apns map[string]*APN, controlIP netip.Addr, rc *recovery.Counter, dp dataplane.Provisioner, log *slog.Logger) *Handler {
	return &Handler{
		log:        log,
		sessions:   session.NewManager(),
		apns:       apns,
		ctrlTEIDs:  teid.NewAllocator(),
		dataplane:  dp,
		controlIP:  controlIP,
		recoveryC:  rc,
		chargingID: teid.NewAllocator(),
	}
}

// Sessions exposes the session manager for observability (e.g. future API
// routes) without giving out mutation access beyond what Manager itself
// allows.
func (h *Handler) Sessions() *session.Manager { return h.sessions }

// Handle dispatches an inbound S5/S8-C request. Implements transport.Handler.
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
		h.log.Warn("S5/S8-C: unhandled message type", "from", addr, "msg_type", hdr.MessageType)
	}
}

// handleEcho answers inbound GTPv2-C Echo Request messages per TS 29.274
// Rel-15 §7.1.1/§7.1.2. Recovery is Mandatory in Echo Request per Table
// 7.1.1-1, but §7.7.6 exempts Echo Request from the "Mandatory IE missing"
// rejection rule, so a request with no Recovery IE is still answered
// normally. Unchanged from Stage A Phase 1 (moved here from
// cmd/vectorcore-smf/main.go so one Handler covers the whole S5/S8-C
// endpoint — transport.Conn supports only one registered Handler).
func (h *Handler) handleEcho(conn *transport.Conn, addr *net.UDPAddr, hdr message.Header, raw []byte) {
	_, ies, err := message.Parse(raw)
	if err != nil {
		h.log.Warn("S5/S8-C: failed to parse Echo Request", "from", addr, "error", err)
		return
	}
	req := message.ParseEchoRequest(hdr, ies)
	resp, err := message.MarshalEchoResponse(req, h.recoveryC.Value())
	if err != nil {
		h.log.Warn("S5/S8-C: failed to marshal Echo Response", "to", addr, "error", err)
		return
	}
	if err := conn.Reply(addr, resp); err != nil {
		h.log.Warn("S5/S8-C: failed to send Echo Response", "to", addr, "error", err)
	}
}

func (h *Handler) recovery() *ie.IE { return ie.NewRecovery(h.recoveryC.Value()) }

// buildResponsePCO implements Stage A Phase 5's PCO baseline: DNS and IPv4
// MTU, per TS 24.008 §10.5.6.3.1 (see internal/gtpv2/pco). Returns nil if
// reqPCO is absent/unparseable or the request carried nothing this phase
// supports responding to — PCO is Conditional on the response (Table
// 7.2.2-1), never Mandatory, so "nothing to offer" is a normal outcome,
// not an error.
//
// Per TS 24.008's own unsupported-container rule ("If the additional
// parameters list contains a container identifier that is not supported
// by the receiving entity the corresponding unit shall be ignored"):
// anything the UE requests beyond DNS/MTU (P-CSCF, IPv6 items, MSISDN,
// etc. — out of scope until later stages) is silently omitted from the
// response, never rejected or logged as an error.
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
		// Malformed PCO from the UE: per this phase's scope, respond with
		// no PCO at all rather than rejecting the whole session over a
		// non-critical optional container — the session's other IEs are
		// still valid and independently mandatory-checked.
		h.log.Warn("S5/S8-C: malformed PCO in Create Session Request, omitting PCO from response", "error", err)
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
	// IDIPAddressAllocViaNAS: MS-to-network-only indicator per TS 24.008
	// (network-to-MS list marks 0x000A "Reserved") — never echoed back,
	// and this project always allocates via NAS signalling regardless, so
	// no state needs to change in response to seeing it.

	if len(resp.Entries) == 0 {
		return nil
	}
	return ie.NewPCO(resp.Marshal())
}

// handleCreateSession implements Create Session Request/Response per TS
// 29.274 Rel-15 §7.2.1/§7.2.2 — see the compliance doc's IE-conditionality
// section for the full citation trail.
func (h *Handler) handleCreateSession(conn *transport.Conn, addr *net.UDPAddr, hdr message.Header, raw []byte) {
	_, ies, err := message.Parse(raw)
	if err != nil {
		h.log.Warn("S5/S8-C: failed to parse Create Session Request", "from", addr, "error", err)
		return
	}
	req, err := message.ParseCreateSessionRequest(hdr, ies)
	if err != nil {
		var missing *message.MissingIEError
		if errors.As(err, &missing) {
			h.respondCreateSessionMandatoryIEMissing(conn, addr, hdr, ies, missing.IEType)
			return
		}
		h.log.Warn("S5/S8-C: failed to decode Create Session Request", "from", addr, "error", err)
		return
	}

	imsi, err := req.IMSI.IMSIValue()
	if err != nil {
		h.log.Warn("S5/S8-C: Create Session Request has malformed IMSI", "from", addr, "error", err)
		return
	}
	apnName, err := req.APN.APNValue()
	if err != nil {
		h.log.Warn("S5/S8-C: Create Session Request has malformed APN", "from", addr, "imsi", imsi, "error", err)
		return
	}
	pdnType, err := req.PDNType.PDNTypeValue()
	if err != nil {
		h.log.Warn("S5/S8-C: Create Session Request has malformed PDN Type", "from", addr, "imsi", imsi, "error", err)
		return
	}

	apn, ok := h.apns[apnName]
	if !ok {
		h.log.Info("S5/S8-C: Create Session Request rejected — unknown APN", "from", addr, "imsi", imsi, "apn", apnName)
		h.respondCreateSessionReject(conn, addr, req, ie.CauseMissingOrUnknownAPN)
		return
	}
	// Per TS 23.401 §5.3.1.1's operator-policy-driven PDN type restriction
	// mechanism: this phase's policy is "IPv4 only" — every non-IPv4 PDN
	// Type value is rejected the same way, per Table 8.34-1/8.14-1's full
	// value set (IPv6=2, IPv4v6=3, Non-IP=4).
	if pdnType != ie.PDNTypeIPv4 {
		h.log.Info("S5/S8-C: Create Session Request rejected — non-IPv4 PDN type", "from", addr, "imsi", imsi, "pdn_type", pdnType)
		h.respondCreateSessionReject(conn, addr, req, ie.CausePreferredPDNTypeNotSupported)
		return
	}

	// Rule C8: re-attach collision — tear down any existing session for
	// this IMSI before establishing the new one. No PFCP/UPF session
	// exists yet (Phase 3/4), so only local state is released; see rule
	// C13's N/A note in the compliance doc.
	if old, existed := h.sessions.Delete(imsi); existed {
		h.log.Info("S5/S8-C: re-attach — tearing down prior session", "imsi", imsi)
		h.releaseSession(old)
	}

	ueIP, err := apn.Pool.Allocate()
	if err != nil {
		h.log.Warn("S5/S8-C: Create Session Request rejected — IPv4 pool exhausted", "from", addr, "imsi", imsi, "apn", apnName, "error", err)
		h.respondCreateSessionReject(conn, addr, req, ie.CauseAllDynamicAddressesOccupied)
		return
	}

	localTEID, err := h.ctrlTEIDs.Alloc()
	if err != nil {
		h.log.Error("S5/S8-C: control TEID allocation failed", "from", addr, "imsi", imsi, "error", err)
		apn.Pool.Release(ueIP)
		h.respondCreateSessionReject(conn, addr, req, ie.CauseSystemFailure)
		return
	}

	children, _ := req.BearerContexts[0].ChildIEs() // validated non-empty and containing EBI+QoS in ParseCreateSessionRequest
	ebi, _ := ie.FindFirst(children, ie.TypeEBI).EBIValue()
	qosIE := ie.FindFirst(children, ie.TypeBearerQoS)
	qos, err := qosIE.BearerQoSValue()
	if err != nil {
		h.log.Warn("S5/S8-C: Create Session Request has malformed Bearer QoS", "from", addr, "imsi", imsi, "error", err)
		h.ctrlTEIDs.Free(localTEID)
		apn.Pool.Release(ueIP)
		h.respondCreateSessionReject(conn, addr, req, ie.CauseMandatoryIEIncorrect)
		return
	}

	sgwF, _ := req.FTEID.FTEIDValue() // validated non-nil in ParseCreateSessionRequest

	// SGW-U's S5/S8-U F-TEID (Bearer Context instance 2): needed *before*
	// dataplane provisioning so the downlink FAR's Outer Header Creation
	// can point at it immediately (see dataplane.PFCPProvisioner's doc
	// comment on why deferring this to a later Modify Bearer isn't done
	// this phase). C per TS 29.274 Table 7.2.1-2 — parsed here rather than
	// after Provision, unlike Phase 2's original ordering.
	var sgwUplinkFTEID dataplane.FTEID
	if sgwuF := ie.FindInstance(children, ie.TypeFTEID, 2); sgwuF != nil {
		if f, ferr := sgwuF.FTEIDValue(); ferr == nil {
			sgwUplinkFTEID = dataplane.FTEID{TEID: f.TEID, IPv4: f.IPv4}
		}
	}

	provisioned, err := h.dataplane.Provision(context.Background(), dataplane.SessionRef{
		IMSI: imsi, EBI: ebi, UEIP: ueIP, SGWUplinkFTEID: sgwUplinkFTEID,
		NetworkInstance: apn.NetworkInstance,
	})
	if err != nil {
		h.log.Error("S5/S8-C: dataplane provisioning failed", "from", addr, "imsi", imsi, "error", err)
		h.ctrlTEIDs.Free(localTEID)
		apn.Pool.Release(ueIP)
		h.respondCreateSessionReject(conn, addr, req, ie.CauseSystemFailure)
		return
	}

	chargingID, err := h.chargingID.Alloc()
	if err != nil {
		h.log.Error("S5/S8-C: charging ID allocation failed", "from", addr, "imsi", imsi, "error", err)
		h.dataplane.Release(context.Background(), dataplane.SessionRef{IMSI: imsi, EBI: ebi}, provisioned)
		h.ctrlTEIDs.Free(localTEID)
		apn.Pool.Release(ueIP)
		h.respondCreateSessionReject(conn, addr, req, ie.CauseSystemFailure)
		return
	}

	sess := &session.Session{
		IMSI:            imsi,
		APN:             apnName,
		PDNType:         ie.PDNTypeIPv4,
		UEIP:            ueIP,
		DefaultEBI:      ebi,
		BearerQoS:       session.BearerQoS{PCI: qos.PCI, PVI: qos.PVI, PL: qos.PL, QCI: qos.QCI, MBRUL: qos.MBRUL, MBRDL: qos.MBRDL, GBRUL: qos.GBRUL, GBRDL: qos.GBRDL},
		SGWControlFTEID: session.FTEID{TEID: sgwF.TEID, IPv4: sgwF.IPv4},
		SMFControlTEID:  localTEID,
		UPFProvisioned:  provisioned,
		ChargingID:      chargingID,
	}
	if req.MSISDN != nil {
		sess.MSISDN, _ = req.MSISDN.MSISDNValue()
	}
	if req.MEI != nil {
		sess.MEI, _ = req.MEI.MEIValue()
	}
	if sgwUplinkFTEID.TEID != 0 {
		sess.SGWUserPlaneFTEID = session.FTEID{TEID: sgwUplinkFTEID.TEID, IPv4: sgwUplinkFTEID.IPv4}
	}

	if err := h.sessions.Put(sess); err != nil {
		// C8 already deleted any prior session for this IMSI above, so
		// this should be unreachable; treat as a system failure rather
		// than panicking, and roll back every resource just allocated.
		h.log.Error("S5/S8-C: session Put failed unexpectedly", "imsi", imsi, "error", err)
		h.dataplane.Release(context.Background(), dataplane.SessionRef{IMSI: imsi, EBI: ebi}, provisioned)
		h.ctrlTEIDs.Free(localTEID)
		apn.Pool.Release(ueIP)
		h.respondCreateSessionReject(conn, addr, req, ie.CauseSystemFailure)
		return
	}

	bearerCtx := ie.NewBearerContext(0,
		ie.NewEBI(ebi),
		ie.NewCause(ie.CauseRequestAccepted, 0, 0, 0, nil),
		ie.NewFTEID(2, ie.IFTypeS5S8UPGW, provisioned.FTEID.TEID, provisioned.FTEID.IPv4),
		ie.NewChargingID(chargingID),
	)
	resp, err := message.MarshalCreateSessionResponse(req, ie.CauseRequestAccepted, message.CreateSessionResponseParams{
		PGWFTEID:       ie.NewFTEID(1, ie.IFTypeS5S8CPGW, localTEID, h.controlIP),
		PAA:            ie.NewPAA(ie.PDNTypeIPv4, ueIP),
		APNRestriction: ie.NewAPNRestriction(0), // least restrictive — see compliance doc
		BearerContext:  bearerCtx,
		PCO:            h.buildResponsePCO(apn, req.PCO),
		Recovery:       h.recovery(),
	})
	if err != nil {
		h.log.Error("S5/S8-C: failed to marshal Create Session Response", "imsi", imsi, "error", err)
		return
	}
	if err := conn.Reply(addr, resp); err != nil {
		h.log.Warn("S5/S8-C: failed to send Create Session Response", "to", addr, "imsi", imsi, "error", err)
		return
	}
	h.log.Info("S5/S8-C: Create Session — accepted",
		"imsi", imsi, "apn", apnName, "ue_ip", ueIP,
		"sgw_teid", sgwF.TEID, "smf_teid", localTEID, "ebi", ebi)
}

func (h *Handler) respondCreateSessionReject(conn *transport.Conn, addr *net.UDPAddr, req *message.CreateSessionRequest, cause uint8) {
	resp, err := message.MarshalCreateSessionResponse(req, cause, message.CreateSessionResponseParams{Recovery: h.recovery()})
	if err != nil {
		h.log.Error("S5/S8-C: failed to marshal Create Session reject", "error", err)
		return
	}
	if err := conn.Reply(addr, resp); err != nil {
		h.log.Warn("S5/S8-C: failed to send Create Session reject", "to", addr, "error", err)
	}
}

// respondCreateSessionMandatoryIEMissing handles the case where
// ParseCreateSessionRequest itself failed (a message-level mandatory IE,
// e.g. Sender F-TEID, is absent) — there is no *CreateSessionRequest to
// build a normal response from. Per TS 29.274 Rel-15 §7.7.1's note: "the
// node may not look up the remote peer's TEID and set the GTPv2-C header
// TEID to zero in the response message. However in this case, the cause
// code shall not be set to Context not found" — TEID=0 is used when the
// Sender F-TEID itself is what's missing; otherwise it is extracted
// directly from the raw IEs.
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
		h.log.Error("S5/S8-C: failed to marshal Create Session mandatory-IE-missing response", "error", err)
		return
	}
	if err := conn.Reply(addr, resp); err != nil {
		h.log.Warn("S5/S8-C: failed to send Create Session mandatory-IE-missing response", "to", addr, "error", err)
	}
}

// releaseSession frees every resource a Session holds. Once Phase 3/4
// land, this must also send a PFCP Session Deletion to the UPF (rule
// C13) — not needed yet since no such session exists.
func (h *Handler) releaseSession(sess *session.Session) {
	if apn, ok := h.apns[sess.APN]; ok {
		apn.Pool.Release(sess.UEIP)
	}
	h.ctrlTEIDs.Free(sess.SMFControlTEID)
	h.dataplane.Release(context.Background(), dataplane.SessionRef{IMSI: sess.IMSI, EBI: sess.DefaultEBI}, sess.UPFProvisioned)
}

// handleModifyBearer implements Modify Bearer Request/Response per TS
// 29.274 Rel-15 §7.2.7/§7.2.8. No dedicated-bearer/TFT model exists yet
// (Stage B), so this phase only reaffirms a known session (Cause=16) or
// reports Context Not Found for an unknown one — see the compliance
// doc's SGW-interop note on why this is sufficient for what
// vectorcore-sgw's ModifyBearerFromS11 actually needs from a response.
func (h *Handler) handleModifyBearer(conn *transport.Conn, addr *net.UDPAddr, hdr message.Header, raw []byte) {
	_, ies, err := message.Parse(raw)
	if err != nil {
		h.log.Warn("S5/S8-C: failed to parse Modify Bearer Request", "from", addr, "error", err)
		return
	}
	req := message.ParseModifyBearerRequest(hdr, ies)

	sess, ok := h.sessions.GetByTEID(hdr.TEID)
	cause := ie.CauseRequestAccepted
	var peerTEID uint32
	if !ok {
		cause = ie.CauseContextNotFound
		// No session to source a peer TEID from; TEID=0 per §7.7.1's note
		// (cause is not Context Not Found's forbidden combination — that
		// restriction applies to the *lookup-by-header-TEID* failure mode
		// generally, not to what we put in our own response TEID field).
	} else {
		peerTEID = sess.SGWControlFTEID.TEID
	}

	resp, err := message.MarshalModifyBearerResponse(req, peerTEID, cause, h.recovery())
	if err != nil {
		h.log.Error("S5/S8-C: failed to marshal Modify Bearer Response", "error", err)
		return
	}
	if err := conn.Reply(addr, resp); err != nil {
		h.log.Warn("S5/S8-C: failed to send Modify Bearer Response", "to", addr, "error", err)
		return
	}
	if ok {
		h.log.Info("S5/S8-C: Modify Bearer — accepted", "imsi", sess.IMSI)
	} else {
		h.log.Info("S5/S8-C: Modify Bearer — unknown session", "header_teid", hdr.TEID)
	}
}

// handleDeleteSession implements Delete Session Request/Response per TS
// 29.274 Rel-15 §7.2.9.1/§7.2.9.2. The SGW addresses this request to our
// own SMFControlTEID (see session.Session.SMFControlTEID's doc comment),
// so the session is looked up by header TEID, not by any IE content.
func (h *Handler) handleDeleteSession(conn *transport.Conn, addr *net.UDPAddr, hdr message.Header, raw []byte) {
	_, ies, err := message.Parse(raw)
	if err != nil {
		h.log.Warn("S5/S8-C: failed to parse Delete Session Request", "from", addr, "error", err)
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

	resp, err := message.MarshalDeleteSessionResponse(req, peerTEID, cause, h.recovery())
	if err != nil {
		h.log.Error("S5/S8-C: failed to marshal Delete Session Response", "error", err)
		return
	}
	if err := conn.Reply(addr, resp); err != nil {
		h.log.Warn("S5/S8-C: failed to send Delete Session Response", "to", addr, "error", err)
		return
	}

	if ok {
		h.sessions.Delete(sess.IMSI)
		h.releaseSession(sess)
		h.log.Info("S5/S8-C: Delete Session — accepted", "imsi", sess.IMSI)
	} else {
		h.log.Info("S5/S8-C: Delete Session — unknown session", "header_teid", hdr.TEID)
	}
}
