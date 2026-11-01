package gtpc

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"

	"vectorcore-upf/internal/gtpv2/ie"
	"vectorcore-upf/internal/gtpv2/message"
	"vectorcore-upf/internal/gtpv2/transport"
	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/session"
)

// Modify Bearer Request/Response (audit M-1) per TS 29.274 Rel-15
// §7.2.7/§7.2.8 — see docs/compliance/m1-modify-bearer.md. The S5/S8 SGW
// sends it for an SGW relocation (TAU/RAU/handover with SGW change: a new
// Sender F-TEID and a new S5/8-U SGW F-TEID per bearer), to forward
// Secondary RAT Usage Data Reports, and for procedures with nothing for
// this SMF to change (e.g. a Service Request without SGW change). No IE is
// mandatory at message level: "The PGW should not consider a Modify Bearer
// Request with zero IE as an error."

// bearerContextIE is how an error inside a Bearer Context is reported:
// the grouped IE, by type and instance, as audit M-5 does for Create
// Session (TS 29.274 §7.7.6/§7.7.8 "the type and instance of the
// offending IE").
func bearerContextIE(instance uint8) *ie.IE {
	return &ie.IE{Type: ie.TypeBearerContext, Instance: instance}
}

// mbBearer is one Bearer Context to be modified (Table 7.2.7-2) and its
// outcome.
type mbBearer struct {
	ebi   uint8
	cause uint8
	// newPeer is the bearer's new S5/8-U SGW F-TEID (instance 1), nil if
	// the request did not change it.
	newPeer *dataplane.FTEID
	// slot is a dedicated bearer's UPF slot, 0 for the default bearer
	// (only meaningful when cause is Request accepted). Audit M-15: any
	// of the session's dedicated bearers.
	slot uint8
}

// mbRequestError is a §7.7 protocol error: the request is rejected as a
// whole.
type mbRequestError struct {
	cause     uint8
	offending *ie.IE
	err       error
}

func (e *mbRequestError) Error() string { return e.err.Error() }

func mbReject(cause uint8, offending *ie.IE, msg string) *mbRequestError {
	return &mbRequestError{cause: cause, offending: offending, err: errors.New(msg)}
}

// handleModifyBearer implements Modify Bearer Request/Response. The
// session is looked up by header TEID — the SGW addresses the request to
// this SMF's own control TEID. Order: validate everything (§7.7: a
// protocol error discards the request), apply the user-plane change on the
// UPF, commit the new SGW F-TEIDs only if the default bearer succeeded
// (§7.2.8: "If handling of default bearer fails, then Cause at the message
// level shall be a failure cause"), then answer.
func (h *Handler) handleModifyBearer(conn *transport.Conn, addr *net.UDPAddr, hdr message.Header, raw []byte) {
	_, ies, err := message.Parse(raw)
	if err != nil {
		h.log.Warn("GTPv2-C: failed to parse Modify Bearer Request", "from", addr, "error", err)
		h.rejectParseError(conn, addr, hdr, err)
		return
	}
	req := message.ParseModifyBearerRequest(hdr, ies)

	sess, ok := h.sessions.GetByTEID(hdr.TEID)
	if !ok {
		h.replyModifyBearer(conn, addr, req, 0, ie.CauseContextNotFound)
		h.log.Info("GTPv2-C: Modify Bearer — unknown session", "header_teid", hdr.TEID)
		return
	}
	log := h.log.With("imsi", sess.IMSI, "access", sess.AccessType.String())
	stored := h.sessions.SGWControl(sess)

	newControl, rerr := h.mbSenderFTEID(sess, req)
	respTEID := stored.TEID
	if newControl != nil {
		// Rule C4: the response goes to the TEID the requesting (possibly
		// new) SGW gave in its Sender F-TEID.
		respTEID = newControl.TEID
	}
	hi, _ := req.Indication.IndicationHIValue()
	var modified []mbBearer
	var removed []mbBearer
	if rerr == nil && !hi {
		// Table 7.2.7-1: "When Handover Indication flag is set to 1 ...,
		// the PGW shall ignore this IE."
		modified, rerr = h.mbBearersToModify(sess, req)
	}
	if rerr == nil {
		removed, rerr = h.mbBearersToRemove(sess, req)
	}
	if rerr != nil {
		var re *mbRequestError
		errors.As(rerr, &re)
		log.Warn("GTPv2-C: Modify Bearer Request rejected", "cause", re.cause, "error", re.err)
		h.replyModifyBearer(conn, addr, req, respTEID, re.cause, ie.NewCause(re.cause, 0, 0, 0, re.offending))
		return
	}

	h.recordSecondaryRATUsage(log, sess, req)
	h.applyDownlinkPeers(log, sess, modified)

	cause := mbMessageCause(sess, modified)
	relocated := newControl != nil && *newControl != stored
	if cause == ie.CauseRequestAccepted || cause == ie.CauseRequestAcceptedPartially {
		var defaultPeer *session.FTEID
		for _, b := range modified {
			if b.newPeer == nil || b.cause != ie.CauseRequestAccepted {
				continue
			}
			f := session.FTEID{TEID: b.newPeer.TEID, IPv4: b.newPeer.IPv4}
			if b.slot == 0 {
				defaultPeer = &f
			} else if db, ok := h.sessions.DedicatedBearer(sess, b.ebi); ok {
				db.SGWUserPlaneFTEID = f
				h.sessions.PutDedicatedBearer(sess, db)
			}
		}
		if !h.sessions.RelocateSGW(sess, newControl, defaultPeer) {
			// Released while this request was in progress.
			h.replyModifyBearer(conn, addr, req, respTEID, ie.CauseContextNotFound)
			return
		}
	} else {
		relocated = false
	}

	var extra []*ie.IE
	if relocated && sess.MSISDN != "" {
		// Table 7.2.8-1: "This IE shall be included on S5/S8 interfaces by
		// the PGW if it is stored in its UE context and if this message is
		// triggered due to TAU/RAU/HO with SGW relocation."
		extra = append(extra, ie.NewMSISDN(sess.MSISDN))
	}
	for _, b := range modified {
		// Table 7.2.7-1 NOTE 1: "If Bearer Contexts to be modified IE(s) is
		// received in the Modify Bearer Request message, the PGW shall
		// include corresponding Bearer Contexts modified IE(s)".
		children := []*ie.IE{ie.NewEBI(b.ebi), ie.NewCause(b.cause, 0, 0, 0, nil)}
		if relocated && b.cause == ie.CauseRequestAccepted {
			// Table 7.2.8-2: "Charging ID | C | This IE shall be present on
			// the S5/S8 interface if this message is triggered due to ...
			// TAU/RAU/HO with SGW relocation". This SMF assigns one
			// Charging ID per PDN connection.
			children = append(children, ie.NewChargingID(sess.ChargingID))
		}
		extra = append(extra, ie.NewBearerContext(0, children...))
	}
	for _, b := range removed {
		// Table 7.2.8-1: "Bearer Contexts marked for removal | C | ...
		// Shall be included if request message contained Bearer Contexts
		// to be removed." Instance 1; Table 7.2.8-3: EBI and Cause, both M.
		extra = append(extra, ie.NewBearerContext(1, ie.NewEBI(b.ebi), ie.NewCause(b.cause, 0, 0, 0, nil)))
	}
	if !h.replyModifyBearer(conn, addr, req, respTEID, cause, extra...) {
		return
	}

	if hi {
		// TS 23.402 §8.2.1.1 step 13: this Modify Bearer Request would
		// prompt the downlink switch to 3GPP access; this SMF already
		// switched on the handover Create Session Request (see
		// handover.go), so there is nothing left to do.
		log.Info("GTPv2-C: Modify Bearer with Handover Indication — downlink already switched at Create Session")
	}
	if relocated {
		log.Info("GTPv2-C: Modify Bearer — SGW relocated", "cause", cause,
			"old_sgw", stored.IPv4, "new_sgw", newControl.IPv4, "new_sgw_teid", newControl.TEID)
		return
	}
	log.Info("GTPv2-C: Modify Bearer — answered", "cause", cause, "bearers", len(modified))
}

// replyModifyBearer sends a Modify Bearer Response. extra may start with a
// Cause carrying an offending IE, which then replaces the plain one.
func (h *Handler) replyModifyBearer(conn *transport.Conn, addr *net.UDPAddr, req *message.ModifyBearerRequest, peerTEID uint32, cause uint8, extra ...*ie.IE) bool {
	var resp []byte
	var err error
	if len(extra) > 0 && extra[0].Type == ie.TypeCause {
		resp, err = message.Marshal(message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeModifyBearerResponse, TEID: peerTEID, SequenceNumber: req.Header.SequenceNumber},
			append(extra[:1:1], h.recoveryIEs()...))
	} else {
		resp, err = message.MarshalModifyBearerResponse(req, peerTEID, cause, h.recovery(), extra...)
	}
	if err != nil {
		h.log.Error("GTPv2-C: failed to marshal Modify Bearer Response", "error", err)
		return false
	}
	if err := conn.Reply(addr, resp); err != nil {
		h.log.Warn("GTPv2-C: failed to send Modify Bearer Response", "to", addr, "error", err)
		return false
	}
	return true
}

// recoveryIEs is h.recovery() as a slice (empty when there is none).
func (h *Handler) recoveryIEs() []*ie.IE {
	if r := h.recovery(); r != nil {
		return []*ie.IE{r}
	}
	return nil
}

// mbSenderFTEID validates the Sender F-TEID for Control Plane (Table
// 7.2.7-1, instance 0, C): "The new SGW shall include this IE on the S5
// and S8 interfaces for a TAU/RAU/Handover with a SGW change." Returns nil
// when absent. A malformed value or the wrong Interface Type is a
// verifiable conditional IE with a semantically invalid value — §7.7.8
// "Mandatory IE incorrect".
func (h *Handler) mbSenderFTEID(sess *session.Session, req *message.ModifyBearerRequest) (*session.FTEID, error) {
	if req.FTEID == nil {
		return nil, nil
	}
	offending := &ie.IE{Type: ie.TypeFTEID, Instance: 0}
	v, err := req.FTEID.FTEIDValue()
	if err != nil {
		return nil, mbReject(ie.CauseMandatoryIEIncorrect, offending, "malformed Sender F-TEID: "+err.Error())
	}
	if want := h.accessConfigs[sess.AccessType].PeerControlIFType; v.IntfType != want {
		return nil, mbReject(ie.CauseMandatoryIEIncorrect, offending, "Sender F-TEID has the wrong Interface Type")
	}
	if !v.IPv4.IsValid() {
		// This SMF's GTPv2-C runs over IPv4 only.
		return nil, mbReject(ie.CauseServiceNotSupported, nil, "Sender F-TEID has no IPv4 address")
	}
	return &session.FTEID{TEID: v.TEID, IPv4: v.IPv4}, nil
}

// mbBearersToModify validates the Bearer Contexts to be modified (Table
// 7.2.7-2) and decides each one's outcome. Only the S5/8-U SGW F-TEID
// (instance 1, S5/S8 only) is acted on; instance 0 — the S1 eNodeB F-TEID,
// an S11 IE that vectorcore-sgw copies into its S5/S8 request — is skipped
// (§7.7.9).
func (h *Handler) mbBearersToModify(sess *session.Session, req *message.ModifyBearerRequest) ([]mbBearer, error) {
	handedOver := h.sessions.HandedOver(sess)
	out := make([]mbBearer, 0, len(req.BearerContexts))
	for _, bc := range req.BearerContexts {
		children, err := bc.ChildIEs()
		if err != nil {
			return nil, mbReject(ie.CauseMandatoryIEIncorrect, bearerContextIE(0), "malformed Bearer Context to be modified: "+err.Error())
		}
		ebi, err := mbBearerEBI(children, 0)
		if err != nil {
			return nil, err
		}
		b := mbBearer{ebi: ebi, cause: ie.CauseRequestAccepted}
		if sess.AccessType == session.AccessTypeS5S8 {
			if f := ie.FindInstance(children, ie.TypeFTEID, 1); f != nil {
				v, err := f.FTEIDValue()
				if err != nil || v.IntfType != ie.IFTypeS5S8USGW {
					return nil, mbReject(ie.CauseMandatoryIEIncorrect, bearerContextIE(0), "malformed S5/8-U SGW F-TEID")
				}
				if v.IPv4.IsValid() {
					b.newPeer = &dataplane.FTEID{TEID: v.TEID, IPv4: v.IPv4}
				} else {
					// The UPF builds GTP-U/UDP/IPv4 outer headers only.
					b.cause = ie.CauseServiceNotSupported
				}
			}
		}
		switch {
		case handedOver:
			// The PDN connection moved to another access (audit M-2): this
			// leg has no bearers left to modify.
			b.cause = ie.CauseContextNotFound
		case ebi == sess.DefaultEBI:
		default:
			if db, ok := h.sessions.DedicatedBearer(sess, ebi); ok {
				b.slot = db.Slot
			} else {
				b.cause = ie.CauseContextNotFound
			}
		}
		if b.cause != ie.CauseRequestAccepted {
			b.newPeer = nil
		}
		out = append(out, b)
	}
	return out, nil
}

// mbBearersToRemove reads the Bearer Contexts to be removed (Table
// 7.2.7-3: "EPS Bearer ID | M"). Nothing is deleted — NOTE 3: "these
// bearers will be removed by the MME/SGSN later on by separate procedures"
// — but each is answered in "Bearer Contexts marked for removal".
func (h *Handler) mbBearersToRemove(sess *session.Session, req *message.ModifyBearerRequest) ([]mbBearer, error) {
	out := make([]mbBearer, 0, len(req.BearerContextsToBeRemoved))
	for _, bc := range req.BearerContextsToBeRemoved {
		children, err := bc.ChildIEs()
		if err != nil {
			return nil, mbReject(ie.CauseMandatoryIEIncorrect, bearerContextIE(1), "malformed Bearer Context to be removed: "+err.Error())
		}
		ebi, err := mbBearerEBI(children, 1)
		if err != nil {
			return nil, err
		}
		cause := ie.CauseContextNotFound
		if _, ok := h.sessions.DedicatedBearer(sess, ebi); ok || ebi == sess.DefaultEBI {
			cause = ie.CauseRequestAccepted
		}
		out = append(out, mbBearer{ebi: ebi, cause: cause})
	}
	return out, nil
}

// mbBearerEBI returns a Bearer Context's EPS Bearer ID (M, instance 0).
func mbBearerEBI(children []*ie.IE, bcInstance uint8) (uint8, error) {
	ebiIE := ie.FindInstance(children, ie.TypeEBI, 0)
	if ebiIE == nil {
		return 0, mbReject(ie.CauseMandatoryIEMissing, bearerContextIE(bcInstance), "Bearer Context without an EPS Bearer ID")
	}
	ebi, err := ebiIE.EBIValue()
	if err != nil {
		return 0, mbReject(ie.CauseMandatoryIEIncorrect, bearerContextIE(bcInstance), "malformed EPS Bearer ID: "+err.Error())
	}
	return ebi, nil
}

// applyDownlinkPeers points the UPF's downlink FARs at the bearers' new
// SGW-U F-TEIDs, in one PFCP Session Modification. On failure every bearer
// it covered gets "System failure".
func (h *Handler) applyDownlinkPeers(log *slog.Logger, sess *session.Session, bearers []mbBearer) {
	u := dataplane.DownlinkPeerUpdate{SEID: sess.UPFProvisioned.SEID}
	for _, b := range bearers {
		switch {
		case b.newPeer == nil:
		case b.slot != 0:
			if u.Dedicated == nil {
				u.Dedicated = map[uint8]dataplane.FTEID{}
			}
			u.Dedicated[b.slot] = *b.newPeer
		default:
			u.Default = b.newPeer
		}
	}
	if u.Default == nil && len(u.Dedicated) == 0 {
		return
	}
	if err := h.dataplane.UpdateDownlinkPeers(context.Background(), u); err != nil {
		log.Warn("GTPv2-C: Modify Bearer — UPF downlink update failed", "error", err)
		for i := range bearers {
			if bearers[i].newPeer != nil {
				bearers[i].cause = ie.CauseSystemFailure
				bearers[i].newPeer = nil
			}
		}
	}
}

// mbMessageCause is the response's message-level Cause (§7.2.8): the
// default bearer's failure cause if it failed — "If handling of default
// bearer fails, then Cause at the message level shall be a failure cause"
// — else "Request accepted partially" if another bearer failed, else
// "Request accepted".
func mbMessageCause(sess *session.Session, bearers []mbBearer) uint8 {
	cause := ie.CauseRequestAccepted
	for _, b := range bearers {
		if b.cause == ie.CauseRequestAccepted {
			continue
		}
		if b.ebi == sess.DefaultEBI {
			return b.cause
		}
		cause = ie.CauseRequestAcceptedPartially
	}
	return cause
}

// recordSecondaryRATUsage stores each Secondary RAT Usage Data Report
// (§8.132) addressed to this node: "IRPGW ... If set to 1 the SGW shall
// forward it to PGW and PGW shall store it." The IE is CO, so a malformed
// report, one not meant for the PGW, or one for a bearer this session does
// not have is discarded and the request processed without it (§7.7.8: "All
// semantically incorrect optional information elements in a GTP
// signalling message shall be treated as not present in the message").
// The volumes are not charged yet (audit M-19).
func (h *Handler) recordSecondaryRATUsage(log *slog.Logger, sess *session.Session, req *message.ModifyBearerRequest) {
	if len(req.SecondaryRATUsageDataReports) == 0 {
		return
	}
	for _, raw := range req.SecondaryRATUsageDataReports {
		r, err := raw.SecondaryRATUsageDataReportValue()
		switch {
		case err != nil:
			log.Warn("GTPv2-C: Secondary RAT Usage Data Report discarded", "error", err)
			continue
		case !r.IRPGW:
			log.Warn("GTPv2-C: Secondary RAT Usage Data Report with IRPGW=0 (not addressed to this node) — discarded", "ebi", r.EBI)
			continue
		case r.EBI != sess.DefaultEBI && !h.hasDedicatedBearer(sess, r.EBI):
			log.Warn("GTPv2-C: Secondary RAT Usage Data Report for an unknown bearer — discarded", "ebi", r.EBI)
			continue
		}
		if h.sessions.RecordSecondaryRATUsage(sess, r.RATType, r.UL, r.DL, r.End) {
			log.Info("GTPv2-C: Secondary RAT usage recorded (not charged)", "rat_type", r.RATType, "ebi", r.EBI,
				"ul_octets", r.UL, "dl_octets", r.DL, "start", r.Start, "end", r.End)
		}
	}
}

// invalidDeletePeer applies Table 7.2.9.1-1's Sender F-TEID rule to a
// Delete Session Request (audit M-1): "the PGW shall only accept the
// Delete Session Request message when the Sender F-TEID for Control Plane
// in this message is the same as the Sender F-TEID for Control Plane that
// was last received in either the Create Session Request message or the
// Modify Bearer Request message", and NOTE 6: "the old SGW may send a
// Delete Session Request towards the PGW for a PDN connection which has
// already been relocated to a new SGW. In this case, the PGW shall reject
// the Delete Session Request message with the cause "Invalid peer"."
// vectorcore-sgw sends no Sender F-TEID in its Delete Session Request, so
// for a relocated session a request from another address than the current
// SGW's is rejected too. The Sender F-TEID is O: a malformed one is
// treated as absent (§7.7.8).
func (h *Handler) invalidDeletePeer(sess *session.Session, req *message.DeleteSessionRequest, from *net.UDPAddr) bool {
	current := h.sessions.SGWControl(sess)
	if req.FTEID != nil {
		if v, err := req.FTEID.FTEIDValue(); err == nil {
			return v.TEID != current.TEID || v.IPv4 != current.IPv4
		}
	}
	if !h.sessions.SGWRelocated(sess) {
		return false
	}
	src, ok := netip.AddrFromSlice(from.IP)
	return !ok || src.Unmap() != current.IPv4
}

func (h *Handler) hasDedicatedBearer(sess *session.Session, ebi uint8) bool {
	_, ok := h.sessions.DedicatedBearer(sess, ebi)
	return ok
}
