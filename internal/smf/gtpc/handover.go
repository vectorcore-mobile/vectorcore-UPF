package gtpc

// Access handover between 3GPP (S5/S8) and non-3GPP (S2a/S2b) access —
// audit M-2, TS 23.402 Rel-15 §8.6.1.1 (untrusted non-3GPP with GTP on
// S2b to E-UTRAN) and §8.6.2.1 (E-UTRAN to untrusted non-3GPP with GTP on
// S2b). See docs/compliance/m2-access-handover.md for the spec review.
//
// A Create Session Request with the Handover Indication for an IMSI and
// APN that already has a PDN connection on the other kind of access moves
// that PDN connection instead of creating a second one:
//   - the UE keeps its IP address / prefix ("The Create Session Response
//     contains the IP address or the prefix that was assigned to the UE
//     while it was connected to the non-3GPP IP access") and the Charging
//     Id ("the Charging Id previously assigned to the PDN connection");
//   - the PFCP session, its URR (charging continuity), the Gx and Gy
//     sessions and the RADIUS accounting session stay as they are;
//   - the new access gets its own control TEID and a new uplink PDR, and
//     the downlink FAR is switched to the new access peer;
//   - the PCRF is told of the access change (CCR-U) when it asked to be;
//   - the old access is released with a Delete Bearer Request carrying the
//     handover cause (§8.6.1.1 step 18 / §8.2.3 step 11).
//
// Downlink switch timing: for 3GPP → non-3GPP, §8.6.2.1 NOTE 2 says the
// HI "should not delay the switching of DL user plane traffic", so the
// switch is made on the Create Session Request. For non-3GPP → 3GPP,
// §8.2.1.1 step 7 says the PDN GW "should not switch the tunnel ... at
// this point" and step 13 has the SGW send a Modify Bearer Request to
// prompt the switch — but vectorcore-sgw only forwards Modify Bearer on
// S5/S8 to carry NSA Secondary RAT usage reports
// (internal/sgwc/s11/handler.go secondaryRATReportTargetSessions), so that
// prompt never arrives. This SMF therefore switches on the Create Session
// Request in both directions (a "should not", not a "shall not"); a
// Modify Bearer Request with HI, if one does arrive, finds the switch
// already made.

import (
	"context"
	"errors"
	"net"

	"vectorcore-upf/internal/gtpv2/ie"
	"vectorcore-upf/internal/gtpv2/message"
	"vectorcore-upf/internal/gtpv2/transport"
	"vectorcore-upf/internal/panicguard"
	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/gx"
	"vectorcore-upf/internal/smf/policy"
	"vectorcore-upf/internal/smf/s6b"
	"vectorcore-upf/internal/smf/session"
)

// ipCanType is the Gx IP-CAN-Type of an access (TS 29.212 §5.3.27:
// "3GPP-EPS (5)", "Non-3GPP-EPS (6)").
func ipCanType(t session.AccessType) uint32 {
	if t.IsNon3GPP() {
		return gx.IPCANTypeNon3GPPEPS
	}
	return gx.IPCANType3GPPEPS
}

// handoverDeleteCause is the Delete Bearer Request Cause that releases
// the old access leg of a handover (TS 29.274 Table 7.2.9.2-1): "RAT
// changed from 3GPP to Non-3GPP" toward an SGW, "Access changed from
// Non-3GPP to 3GPP" toward an ePDG/TWAN.
func handoverDeleteCause(oldAccess session.AccessType) uint8 {
	if oldAccess.IsNon3GPP() {
		return ie.CauseAccessChangedFromNon3GPPTo3GPP
	}
	return ie.CauseRATChangedFrom3GPPToNon3GPP
}

// handoverCreateSession moves src's PDN connection to the access cfg
// describes and answers req. ebi, peerF, qos and peerUplink are req's
// already-validated values (see handleCreateSession).
func (h *Handler) handoverCreateSession(conn *transport.Conn, addr *net.UDPAddr, req *message.CreateSessionRequest, cfg AccessConfig, apn *APN, src *session.Session, ebi uint8, peerF ie.FTEID, qos ie.BearerQoS, peerUplink dataplane.FTEID) {
	logPrefix := cfg.Type.String()
	ctx := context.Background()

	// TS 23.402 §8.6.2.1 step B.2 (and §7.2.4 for an S2b attach): "The PDN
	// GW informs the 3GPP AAA Server of its PDN GW identity and the APN
	// corresponding to the UE's PDN Connection and obtains authorization
	// information". The S6b session follows the PDN connection: one moving
	// to 3GPP access keeps it (released with the PDN connection, §7.9.2
	// step 5); a new authorization replaces an earlier one.
	s6bSessionID := src.S6bSessionID
	var newS6b bool
	if cfg.SupportsS6b && h.s6b != nil && apn.S6bIMSAuth {
		aaRes, aaErr := h.s6b.SendAAR(ctx, s6b.AARParams{IMSI: src.IMSI, APN: src.APN})
		if aaErr != nil || aaRes == nil || !aaRes.Authorized {
			h.log.Warn(logPrefix+": handover S6b authorization failed — PDN connection stays on "+src.AccessType.String(), "imsi", src.IMSI, "apn", src.APN, "error", aaErr)
			h.respondCreateSessionReject(conn, addr, req, ie.CauseUserAuthenticationFailed)
			return
		}
		s6bSessionID, newS6b = aaRes.SessionID, true
	}
	undoS6b := func() {
		if newS6b {
			h.s6b.SendSTR(ctx, s6bSessionID)
		}
	}

	localTEID, err := h.ctrlTEIDs.Alloc()
	if err != nil {
		h.log.Error(logPrefix+": control TEID allocation failed", "from", addr, "imsi", src.IMSI, "error", err)
		undoS6b()
		h.respondCreateSessionReject(conn, addr, req, ie.CauseSystemFailure)
		return
	}

	// PCEF-initiated IP-CAN Session Modification (TS 23.402 §8.2.1.1 step
	// 8, §8.2.3 step 6A), before the response as in those flows. Its PCC
	// changes are applied after the response, once the new access exists.
	var gxUpdate *gx.CCAResult
	if src.GxSessionID != "" {
		if gxClient := h.gx(); gxClient != nil {
			gxUpdate = h.reportAccessChange(ctx, gxClient, src.GxSessionID, cfg, req, peerF)
		}
	}

	// One PFCP Session Modification: the new access's uplink PDR, the
	// downlink FAR switched to the new peer, and the old access's
	// dedicated bearer (if any) removed.
	// Audit M-15: every dedicated bearer of the old access goes.
	srcBearers := h.sessions.DedicatedBearers(src)
	var srcBearerSlots []dataplane.BearerSlot
	for _, b := range srcBearers {
		srcBearerSlots = append(srcBearerSlots, bearerSlot(b))
	}
	leg, err := h.dataplane.SwitchAccessLeg(ctx, dataplane.AccessLegSwitch{
		SEID:                   src.UPFProvisioned.SEID,
		FromUplinkPDRID:        src.UPFProvisioned.UplinkPDRID,
		PeerUplinkFTEID:        peerUplink,
		ChargingEnabled:        apn.ChargingEnabled,
		RemoveDedicatedBearers: srcBearerSlots,
		TrafficEndpoint:        src.UPFProvisioned.TrafficEndpoint,
	})
	if err != nil {
		h.log.Warn(logPrefix+": handover user-plane switch failed — PDN connection stays on "+src.AccessType.String(), "imsi", src.IMSI, "error", err)
		h.ctrlTEIDs.Free(localTEID)
		undoS6b()
		h.respondCreateSessionReject(conn, addr, req, ie.CauseSystemFailure)
		return
	}

	sess := &session.Session{
		IMSI: src.IMSI, AccessType: cfg.Type,
		MSISDN: src.MSISDN, MEI: src.MEI,
		APN:             src.APN,
		PDNType:         src.PDNType,
		UEIP:            src.UEIP,
		UEIPv6:          src.UEIPv6,
		UEIPv6Prefix:    src.UEIPv6Prefix,
		DefaultEBI:      ebi,
		BearerQoS:       session.BearerQoS{PCI: qos.PCI, PVI: qos.PVI, PL: qos.PL, QCI: qos.QCI, MBRUL: qos.MBRUL, MBRDL: qos.MBRDL, GBRUL: qos.GBRUL, GBRDL: qos.GBRDL},
		SGWControlFTEID: session.FTEID{TEID: peerF.TEID, IPv4: peerF.IPv4},
		SMFControlTEID:  localTEID,
		UPFProvisioned: dataplane.Provisioned{
			FTEID: leg.FTEID, SEID: src.UPFProvisioned.SEID, CPSEID: src.UPFProvisioned.CPSEID, UplinkPDRID: leg.UplinkPDRID,
			TrafficEndpoint: src.UPFProvisioned.TrafficEndpoint,
		},
		ChargingID:    src.ChargingID,
		GxSessionID:   src.GxSessionID,
		GySessionID:   src.GySessionID,
		S6bSessionID:  s6bSessionID,
		EstablishedAt: src.EstablishedAt,
		RadiusStarted: src.RadiusStarted,
	}
	if req.MSISDN != nil {
		if v, err := req.MSISDN.MSISDNValue(); err == nil && v != "" {
			sess.MSISDN = v
		}
	}
	if peerUplink.TEID != 0 {
		sess.SGWUserPlaneFTEID = session.FTEID{TEID: peerUplink.TEID, IPv4: peerUplink.IPv4}
	}
	if err := h.sessions.TransferPDN(src, sess); err != nil {
		// src was released while this request was in progress, taking the
		// PFCP session and IP lease with it. A retransmission finds no
		// source and becomes an initial attach.
		h.log.Warn(logPrefix+": handover source released concurrently", "imsi", src.IMSI, "error", err)
		h.ctrlTEIDs.Free(localTEID)
		undoS6b()
		h.respondCreateSessionReject(conn, addr, req, ie.CauseSystemFailure)
		return
	}
	if newS6b && src.S6bSessionID != "" {
		h.s6b.SendSTR(ctx, src.S6bSessionID)
	}
	h.creditAfterHandover(sess)

	bcEntries := []*ie.IE{
		ie.NewEBI(ebi),
		ie.NewCause(ie.CauseRequestAccepted, 0, 0, 0, nil),
		ie.NewFTEID(2, cfg.LocalUserIFType, leg.FTEID.TEID, leg.FTEID.IPv4),
	}
	if cfg.SupportsChargingIDInResponse {
		bcEntries = append(bcEntries, ie.NewChargingID(sess.ChargingID))
	}
	respParams := message.CreateSessionResponseParams{
		PGWFTEID:      ie.NewFTEID(1, cfg.LocalControlIFType, localTEID, h.controlIP),
		PAA:           sessionPAA(sess),
		BearerContext: ie.NewBearerContext(0, bcEntries...),
		Recovery:      h.recovery(),
	}
	if cfg.SupportsAPNRestrictionInResponse {
		respParams.APNRestriction = ie.NewAPNRestriction(0)
	}
	if cfg.SupportsPCO {
		respParams.PCO = h.buildResponsePCO(apn, req.PCO)
	}
	// Audit M-3: an APN-AMBR the PCRF changed in the handover's CCA-U goes
	// in the response (TS 29.274 Table 7.2.2-1: "if the received APN-AMBR
	// has been modified by the PCRF") and onto the UPF's APN-AMBR QER —
	// the new access is told by the response, so no Update Bearer follows.
	var newAMBR *policy.AMBR
	if gxUpdate != nil && gxUpdate.APNAMBR != nil {
		if cur, _ := h.sessions.APNAMBR(sess); cur == nil || *cur != *gxUpdate.APNAMBR {
			newAMBR = gxUpdate.APNAMBR
			respParams.APNAMBR = ie.NewAMBR(clampKbps(newAMBR.UL), clampKbps(newAMBR.DL))
		}
	}
	if newAMBR != nil {
		q := dataplane.SessionQoS{HasMBR: true, MBRUL: newAMBR.UL, MBRDL: newAMBR.DL}
		if err := h.dataplane.UpdateDefaultBearerQoS(ctx, sess.UPFProvisioned.SEID, q); err != nil {
			h.log.Error(logPrefix+": handover APN-AMBR QER update failed", "imsi", sess.IMSI, "error", err)
		}
		h.sessions.WantAPNAMBR(sess, *newAMBR)
		h.sessions.AppliedAPNAMBR(sess, *newAMBR, true)
	}
	resp, err := message.MarshalCreateSessionResponse(req, ie.CauseRequestAccepted, respParams)
	if err != nil {
		h.log.Error(logPrefix+": failed to marshal handover Create Session Response", "imsi", sess.IMSI, "error", err)
	} else if err := conn.Reply(addr, resp); err != nil {
		h.log.Warn(logPrefix+": failed to send handover Create Session Response", "to", addr, "imsi", sess.IMSI, "error", err)
	}
	h.log.Info(logPrefix+": Create Session — handover from "+src.AccessType.String()+" accepted",
		"imsi", sess.IMSI, "apn", sess.APN, "ue_ip", sess.UEIP,
		"peer_teid", peerF.TEID, "smf_teid", localTEID, "ebi", ebi, "old_ebi", src.DefaultEBI)

	panicguard.Go(h.log, "handed-over leg release", func() { h.releaseHandedOverLeg(conn, src) })

	// The old access's dedicated bearers are gone (removed from the UPF by
	// the switch, and with the old access leg): their Charging IDs too.
	for _, b := range srcBearers {
		h.chargingID.Free(b.ChargingID)
	}
	// Audit M-15: the PCC rules moved with the PDN connection
	// (TransferPDN); the CCR-U's changes apply to them, then the bearer
	// binding run sets up the new access's dedicated bearers (TS 23.402
	// §8.2.1.1 step 8 / §8.6.2.1: PCC rules applied once the new access
	// exists).
	if gxUpdate != nil {
		h.sessions.UpdatePCCRules(sess, gxUpdate.Rules, gxUpdate.RemoveNames)
	}
	h.bindBearers(sess)
}

// sessionPAA is the PDN Address Allocation IE for sess's existing address
// (Table 8.14-1 per PDN type).
func sessionPAA(sess *session.Session) *ie.IE {
	switch sess.PDNType {
	case ie.PDNTypeIPv6:
		return ie.NewPAAIPv6(sess.UEIPv6Prefix)
	case ie.PDNTypeIPv4v6:
		return ie.NewPAAIPv4v6(sess.UEIPv6Prefix, sess.UEIP)
	default:
		return ie.NewPAA(ie.PDNTypeIPv4, sess.UEIP)
	}
}

// reportAccessChange sends the Gx CCR-U for a handover to cfg's access and
// returns its successful CCA, or nil (not armed, or failed: the session
// continues on its current PCC rules).
func (h *Handler) reportAccessChange(ctx context.Context, gxClient *gx.Client, gxSessionID string, cfg AccessConfig, req *message.CreateSessionRequest, peerF ie.FTEID) *gx.CCAResult {
	p := gx.AccessChangeParams{GxSessionID: gxSessionID, IPCANType: ipCanType(cfg.Type)}
	if peerF.IPv4.IsValid() {
		p.ANGWAddress = net.IP(peerF.IPv4.AsSlice())
	}
	if req.RATType != nil {
		if v, err := req.RATType.RATTypeValue(); err == nil {
			p.RATType, p.HasRATType = gx.RATTypeFromGTP(v)
		}
	}
	switch cfg.Type {
	case session.AccessTypeS2B:
		p.HasANTrusted, p.ANTrusted = true, gx.ANUntrusted
	case session.AccessTypeS2A:
		p.HasANTrusted, p.ANTrusted = true, gx.ANTrusted
	}
	res, err := gxClient.SendCCRUAccessChange(ctx, p)
	switch {
	case errors.Is(err, gx.ErrAccessChangeNotArmed):
		h.log.Debug("gx: access change not reported — PCRF has not armed RAT_CHANGE or IP-CAN_CHANGE", "gx_session_id", gxSessionID)
		return nil
	case err != nil:
		h.log.Warn("gx: access change CCR-U failed — keeping current PCC rules", "gx_session_id", gxSessionID, "error", err)
		return nil
	case res.ResultCode != 2001:
		h.log.Warn("gx: access change CCR-U rejected — keeping current PCC rules", "gx_session_id", gxSessionID, "result_code", res.ResultCode)
		return nil
	}
	return res
}

// releaseHandedOverLeg releases a handed-over session's old access: TS
// 23.402 §8.6.1.1 step 18 ("The PDN GW shall initiate resource allocation
// deactivation procedure in the untrusted non-3GPP IP access as defined in
// clause 7.9.2") and §8.2.3 step 11 (PDN GW initiated bearer deactivation
// in 3GPP access, TS 23.401 §5.4.4.1). A Delete Bearer Request with the
// default bearer as LBI releases all of the old access's bearers (§7.9.2
// step 2: "The Linked EPS Bearer Identity shall be present and set to the
// identity of the default bearer associated with the PDN connection if the
// PDN GW requests to release all the bearers of the PDN connection"),
// with the handover cause — "When it is performed for a handover, the
// connections associated with the PDN address are released, but the PDN
// address is kept in the PDN GW." The old leg is released locally whatever
// the peer answers (a rejection or no answer still leaves nothing for it
// to carry).
func (h *Handler) releaseHandedOverLeg(conn *transport.Conn, old *session.Session) {
	cause := handoverDeleteCause(old.AccessType)
	peer := h.sessions.SGWControl(old)
	raw, err := message.MarshalDeleteBearerRequestPDN(peer.TEID, conn.AllocSeq(), old.DefaultEBI, cause)
	if err != nil {
		h.log.Error(old.AccessType.String()+": failed to marshal handover Delete Bearer Request", "imsi", old.IMSI, "error", err)
	} else if respRaw, err := conn.Send(context.Background(), peerAddr(peer), raw); err != nil {
		h.log.Warn(old.AccessType.String()+": handover Delete Bearer Request unanswered — releasing the old access locally", "imsi", old.IMSI, "error", err)
	} else if respHdr, respIEs, err := message.Parse(respRaw); err != nil {
		h.log.Warn(old.AccessType.String()+": malformed Delete Bearer Response", "imsi", old.IMSI, "error", err)
	} else if resp, err := message.ParseDeleteBearerResponse(respHdr, respIEs); err != nil {
		h.log.Warn(old.AccessType.String()+": invalid Delete Bearer Response", "imsi", old.IMSI, "error", err)
	} else if c, _ := resp.Cause.CauseValue(); c != ie.CauseRequestAccepted {
		h.log.Warn(old.AccessType.String()+": handover Delete Bearer Request rejected — releasing the old access locally", "imsi", old.IMSI, "cause", c)
	}
	if h.sessions.Remove(old) {
		h.releaseSession(old)
	}
	h.log.Info(old.AccessType.String()+": old access released after handover", "imsi", old.IMSI, "ebi", old.DefaultEBI, "cause", cause)
}

// releaseAccessLeg frees what a handed-over session still owns: its
// control TEID and its uplink PDR. Everything else moved with the PDN
// connection (session.Manager.TransferPDN).
func (h *Handler) releaseAccessLeg(sess *session.Session) {
	h.ctrlTEIDs.Free(sess.SMFControlTEID)
	if err := h.dataplane.RemoveAccessLeg(context.Background(), sess.UPFProvisioned.SEID, sess.UPFProvisioned.UplinkPDRID, sess.UPFProvisioned.TrafficEndpoint); err != nil {
		h.log.Warn(sess.AccessType.String()+": old access uplink PDR removal failed", "imsi", sess.IMSI, "error", err)
	}
}
