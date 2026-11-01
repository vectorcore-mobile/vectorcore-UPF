package gtpc

import (
	"context"
	"fmt"
	"net/netip"
	"net/url"
	"sync"
	"time"

	"vectorcore-upf/internal/ipfilter"
	"vectorcore-upf/internal/panicguard"
	pfcpie "vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/smf/attach"
	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/gy"
	"vectorcore-upf/internal/smf/session"
)

// Audit C-4: the OCS's Final-Unit-Indication (RFC 4006 §5.6, TS 32.299
// §6.5.3), see docs/compliance/c4-final-unit-indication.md. Per online-
// charged PDN connection this file keeps whether the current grant is
// final and what the restriction is once it is used up:
//
//   - TERMINATE (and the default termination action, TS 23.203 §6.1.8):
//     report the used units in a CCR-U without Requested-Service-Unit (TS
//     32.299 §6.5.3: "The Network Element shall send CCR message with
//     CC-Request-Type AVP set to the value UPDATE_REQUEST and report the
//     Used-Service-Unit AVP for the service that has terminated"), then
//     release the PDN connection (user decision; RFC 4006 §5.6: "at least
//     the teardown of the ongoing service session").
//   - REDIRECT / RESTRICT_ACCESS: the UPF applies the quota-action FAR by
//     itself when the quota runs out (TS 29.244 §5.2.2.2.1); this SMF
//     installs the allow-list and sends the intermediate interrogation
//     (RFC 4006 §5.6.2: "When the final granted units have been consumed,
//     the credit-control client MUST perform an intermediate
//     interrogation"), without Requested-Service-Unit ("MUST NOT include
//     any rating related AVP"). At Validity-Time expiry it asks again
//     without Used-Service-Unit; a grant lifts the restriction ("the
//     service element MUST remove all the possible restrictions activated
//     by the graceful service termination process"), a denial releases
//     the PDN connection.

// creditState is one PDN connection's online charging state, keyed by
// its CP-SEID (which a handover keeps).
type creditState struct {
	mu sync.Mutex
	// final is the Final-Unit-Indication of the current grant, nil if the
	// grant is not final.
	final *gy.FinalUnit
	// quotaAction is set while the quota-action FAR exists in the UPF.
	quotaAction bool
	// restricted: REDIRECT or RESTRICT_ACCESS is in effect; rules and
	// allow are its allow-list and the PDRs carrying it.
	restricted bool
	rules      []dataplane.AllowRule
	allow      dataplane.AllowList
	timer      *time.Timer
	done       bool // the PDN connection is gone
}

// FinalUnitConfig is the SMF's local Final-Unit-Indication configuration
// (internal/config/smf: gy.filter_lists, gy.final_unit_validity_seconds).
type FinalUnitConfig struct {
	FilterLists     map[string][]ipfilter.Rule
	DefaultValidity time.Duration
}

// SetFinalUnitConfig installs the Final-Unit-Indication configuration.
func (h *Handler) SetFinalUnitConfig(c FinalUnitConfig) {
	h.creditMu.Lock()
	h.finalUnitCfg = c
	h.creditMu.Unlock()
}

func (h *Handler) finalUnitConfig() FinalUnitConfig {
	h.creditMu.Lock()
	defer h.creditMu.Unlock()
	c := h.finalUnitCfg
	if c.DefaultValidity <= 0 {
		c.DefaultValidity = 300 * time.Second
	}
	return c
}

// credit returns the credit state of the PDN connection with CP-SEID
// cpSEID, creating it.
func (h *Handler) credit(cpSEID uint64) *creditState {
	h.creditMu.Lock()
	defer h.creditMu.Unlock()
	if h.credits == nil {
		h.credits = make(map[uint64]*creditState)
	}
	cs, ok := h.credits[cpSEID]
	if !ok {
		cs = &creditState{}
		h.credits[cpSEID] = cs
	}
	return cs
}

// dropCredit forgets a released PDN connection's credit state and stops
// its Validity-Time timer. It does not wait for cs.mu: a CCR in flight
// under it (up to the Gy request timeout) must not delay the release,
// e.g. the Delete Session Response. Whatever then runs under cs.mu finds
// done set, or a session already removed (terminatePDN's Remove check).
func (h *Handler) dropCredit(cpSEID uint64) {
	h.creditMu.Lock()
	cs, ok := h.credits[cpSEID]
	delete(h.credits, cpSEID)
	h.creditMu.Unlock()
	if !ok {
		return
	}
	go func() {
		cs.mu.Lock()
		cs.done = true
		if cs.timer != nil {
			cs.timer.Stop()
		}
		cs.mu.Unlock()
	}()
}

// initCredit records an attach's CCA-I outcome (attach.Result) for a new
// online-charged PDN connection, and starts the restriction at once when
// the CCA-I granted nothing but asked for REDIRECT or RESTRICT_ACCESS.
func (h *Handler) initCredit(sess *session.Session, r *attach.Result) {
	if sess.GySessionID == "" {
		return
	}
	cs := h.credit(sess.UPFProvisioned.CPSEID)
	cs.mu.Lock()
	defer cs.mu.Unlock()
	cs.final = r.GyFinalUnit
	cs.quotaAction = r.GyRestrictNow || (r.GyFinalUnit != nil && attach.FinalAction(r.GyFinalUnit, h.dataplane) != attach.ActionTerminate)
	if !r.GyRestrictNow {
		return
	}
	if err := h.startRestriction(sess, cs, r.GyValidity); err != nil {
		h.log.Warn("Gy: immediate restriction could not be installed — releasing the PDN connection", "imsi", sess.IMSI, "error", err)
		h.goTerminatePDN(sess, "restriction failed")
	}
}

// handleFinalUnitsUsed handles the usage report of a final grant (the
// quota-action, or stop-forwarding, already applied by the UPF). cs.mu is
// held.
func (h *Handler) handleFinalUnitsUsed(sess *session.Session, cs *creditState, usedBytes uint64) {
	gyClient, _ := h.gy()
	act := attach.FinalAction(cs.final, h.dataplane)
	if act == attach.ActionTerminate {
		if gyClient != nil {
			if _, err := gyClient.SendCCRU(context.Background(), gy.CCRUParams{
				GySessionID: sess.GySessionID, CCRequestNumber: h.sessions.NextGyCCRequestNumber(sess),
				UsedTotalOctets: usedBytes, NoRequested: true,
			}); err != nil {
				h.log.Warn("Gy: final CCR-U failed", "imsi", sess.IMSI, "error", err)
			}
		}
		h.log.Info("Gy: final units used, Final-Unit-Action TERMINATE — releasing the PDN connection", "imsi", sess.IMSI)
		h.goTerminatePDN(sess, "final units used")
		return
	}
	if err := h.startRestriction(sess, cs, 0); err != nil {
		h.log.Warn("Gy: restriction could not be installed — releasing the PDN connection", "imsi", sess.IMSI, "error", err)
		h.goTerminatePDN(sess, "restriction failed")
		return
	}
	if gyClient == nil {
		return
	}
	cca, err := gyClient.SendCCRU(context.Background(), gy.CCRUParams{
		GySessionID: sess.GySessionID, CCRequestNumber: h.sessions.NextGyCCRequestNumber(sess),
		UsedTotalOctets: usedBytes, NoRequested: true,
	})
	h.afterRestrictedCCA(sess, cs, cca, err)
}

// startRestriction installs the allow-list (the UPF already applies the
// quota action) and arms the Validity-Time timer. cs.mu is held.
func (h *Handler) startRestriction(sess *session.Session, cs *creditState, validity time.Duration) error {
	rules, err := h.allowRules(sess, cs.final)
	if err != nil {
		return err
	}
	al := dataplane.AllowList{}
	if len(rules) > 0 {
		al, err = h.dataplane.ChangeCredit(context.Background(), dataplane.CreditChange{
			SEID: sess.UPFProvisioned.SEID, InstallAllowList: rules,
			UplinkPDRID: sess.UPFProvisioned.UplinkPDRID, UEIP: sess.UEIP, UEIPv6: sess.UEIPv6,
		})
		if err != nil {
			return err
		}
	}
	cs.restricted, cs.rules, cs.allow = true, rules, al
	h.log.Info("Gy: Final-Unit-Action in effect", "imsi", sess.IMSI, "action", cs.final.Action, "allow_rules", len(rules))
	h.armValidity(sess.UPFProvisioned.CPSEID, cs, validity)
	return nil
}

// afterRestrictedCCA applies the answer to an interrogation made while
// restricted. cs.mu is held.
func (h *Handler) afterRestrictedCCA(sess *session.Session, cs *creditState, cca *gy.CCAResult, err error) {
	switch {
	case err != nil:
		h.log.Warn("Gy: interrogation during restriction failed — restriction kept, asking again later", "imsi", sess.IMSI, "error", err)
		h.armValidity(sess.UPFProvisioned.CPSEID, cs, 0)
	case cca.ResultCode != 2001:
		// RFC 4006 §5.6.2: "whether he/she will be disconnected or will be
		// granted access ... is dependent on the home service provider
		// policy ... The server will return the appropriate Result-Code";
		// a failure Result-Code ends the service here.
		h.log.Info("Gy: OCS denied service during restriction — releasing the PDN connection", "imsi", sess.IMSI, "result_code", cca.ResultCode)
		h.goTerminatePDN(sess, "service denied")
	case cca.HasGrant && cca.GrantedTotalOctets > 0:
		h.liftRestriction(sess, cs, cca)
	case cca.FinalUnit != nil && attach.FinalAction(cca.FinalUnit, h.dataplane) == attach.ActionTerminate:
		h.log.Info("Gy: no grant, Final-Unit-Action TERMINATE — releasing the PDN connection", "imsi", sess.IMSI)
		h.goTerminatePDN(sess, "no grant")
	default:
		h.armValidity(sess.UPFProvisioned.CPSEID, cs, cca.ValidityTime)
	}
}

// liftRestriction applies a new grant: RFC 4006 §5.6.2 "new quota will be
// returned, the service element MUST remove all the possible restrictions
// activated by the graceful service termination process". cs.mu is held.
func (h *Handler) liftRestriction(sess *session.Session, cs *creditState, cca *gy.CCAResult) {
	q := cca.GrantedTotalOctets
	c := dataplane.CreditChange{SEID: sess.UPFProvisioned.SEID, Quota: &q}
	if len(cs.allow.UplinkPDRs)+len(cs.allow.DownlinkPDRs) > 0 {
		installed := cs.allow
		c.RemoveAllowList = &installed
	}
	h.setQuotaAction(&c, cs, cca.FinalUnit)
	if _, err := h.dataplane.ChangeCredit(context.Background(), c); err != nil {
		h.log.Warn("Gy: new grant could not be applied — restriction kept", "imsi", sess.IMSI, "error", err)
		h.armValidity(sess.UPFProvisioned.CPSEID, cs, 0)
		return
	}
	if cs.timer != nil {
		cs.timer.Stop()
	}
	cs.final, cs.restricted, cs.rules, cs.allow = cca.FinalUnit, false, nil, dataplane.AllowList{}
	cs.quotaAction = c.SetQuotaAction != nil
	h.log.Info("Gy: new grant — restriction lifted", "imsi", sess.IMSI, "granted_bytes", q)
}

// setQuotaAction fills c's quota-action change for a grant whose
// Final-Unit-Indication is fu: provision (or update) the quota-action FAR
// for REDIRECT/RESTRICT_ACCESS, remove it otherwise.
func (h *Handler) setQuotaAction(c *dataplane.CreditChange, cs *creditState, fu *gy.FinalUnit) {
	if attach.FinalAction(fu, h.dataplane) != attach.ActionTerminate {
		c.SetQuotaAction, c.QuotaActionExists = attach.QuotaActionFor(fu), cs.quotaAction
		return
	}
	c.RemoveQuotaAction = cs.quotaAction
}

// armValidity (re)starts the Validity-Time timer: at expiry, RFC 4006
// §5.6.2 "the credit-control client sends a Credit-Control-Request
// (UPDATE_REQUEST) as usual". 0 uses the configured default. cs.mu is
// held.
func (h *Handler) armValidity(cpSEID uint64, cs *creditState, d time.Duration) {
	if d <= 0 {
		d = h.finalUnitConfig().DefaultValidity
	}
	if cs.timer != nil {
		cs.timer.Stop()
	}
	cs.timer = time.AfterFunc(d, func() {
		defer panicguard.Recover(h.log, "Gy Validity-Time re-interrogation", "cp_seid", cpSEID)
		h.validityExpired(cpSEID)
	})
}

// validityExpired re-interrogates the OCS for a restricted PDN connection.
// RFC 4006 §5.6.2: "This message does not include the Used-Service-Unit
// AVP, as there is no allotted quota to report."
func (h *Handler) validityExpired(cpSEID uint64) {
	sess, ok := h.sessions.GetByCPSEID(cpSEID)
	if !ok {
		return
	}
	cs := h.credit(cpSEID)
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.done || !cs.restricted {
		return
	}
	gyClient, _ := h.gy()
	if gyClient == nil {
		h.armValidity(cpSEID, cs, 0)
		return
	}
	var requested uint64
	if apn := h.apns[sess.APN]; apn != nil {
		requested = apn.InitialVolumeQuotaBytes
	}
	cca, err := gyClient.SendCCRU(context.Background(), gy.CCRUParams{
		GySessionID: sess.GySessionID, CCRequestNumber: h.sessions.NextGyCCRequestNumber(sess),
		RequestedTotalOctets: requested, NoUsed: true,
	})
	h.afterRestrictedCCA(sess, cs, cca, err)
}

// applyCCAU handles a CCA-U answering an ordinary usage report (not the
// end of a final grant): renew the quota, start a restriction at once, or
// apply the termination action. urrID is the reporting URR. cs.mu is
// held.
func (h *Handler) applyCCAU(sess *session.Session, cs *creditState, urrID uint32, cca *gy.CCAResult) {
	act := attach.FinalAction(cca.FinalUnit, h.dataplane)
	switch {
	case cca.ResultCode == 2001 && cca.HasGrant && cca.GrantedTotalOctets > 0:
		q := cca.GrantedTotalOctets
		c := dataplane.CreditChange{SEID: sess.UPFProvisioned.SEID, Quota: &q}
		h.setQuotaAction(&c, cs, cca.FinalUnit)
		var err error
		if c.SetQuotaAction == nil && !c.RemoveQuotaAction {
			err = h.dataplane.RenewVolumeQuota(context.Background(), sess.UPFProvisioned.SEID, urrID, q)
		} else {
			_, err = h.dataplane.ChangeCredit(context.Background(), c)
		}
		if err != nil {
			h.log.Warn("PFCP: URR quota renewal failed", "imsi", sess.IMSI, "error", err)
			return
		}
		cs.final, cs.quotaAction = cca.FinalUnit, c.SetQuotaAction != nil
	case cca.ResultCode == 2001 && cca.FinalUnit != nil && act != attach.ActionTerminate:
		// RFC 4006 §5.6.2: an answer with the Final-Unit-Indication but no
		// Granted-Service-Unit — "It immediately starts the graceful
		// service termination without sending any message to the server."
		zero := uint64(0)
		c := dataplane.CreditChange{SEID: sess.UPFProvisioned.SEID, Quota: &zero}
		h.setQuotaAction(&c, cs, cca.FinalUnit)
		if _, err := h.dataplane.ChangeCredit(context.Background(), c); err != nil {
			h.log.Warn("Gy: quota action could not be provisioned — releasing the PDN connection", "imsi", sess.IMSI, "error", err)
			h.goTerminatePDN(sess, "restriction failed")
			return
		}
		cs.final, cs.quotaAction = cca.FinalUnit, true
		if err := h.startRestriction(sess, cs, cca.ValidityTime); err != nil {
			h.log.Warn("Gy: restriction could not be installed — releasing the PDN connection", "imsi", sess.IMSI, "error", err)
			h.goTerminatePDN(sess, "restriction failed")
		}
	default:
		// A failure Result-Code (e.g. 4012), no or zero grant with no
		// Final-Unit-Indication, or TERMINATE: TS 32.299 §6.5.3 "When zero
		// quota has been granted by the OCS, the termination action shall
		// be enforced at the reception of the CCA message", and TS 23.203
		// §6.1.8 "The OCS shall provide the termination action to the
		// PCEF/TDF before denying credit; otherwise the PCEF/TDF default
		// termination action will be performed". The used units were
		// already reported in this CCR-U.
		h.log.Info("Gy: no quota granted — releasing the PDN connection (termination action)", "imsi", sess.IMSI, "result_code", cca.ResultCode, "final_unit", cca.FinalUnit != nil)
		h.goTerminatePDN(sess, "no quota granted")
	}
}

// goTerminatePDN runs terminatePDN in the background under panicguard
// (audit M-9).
func (h *Handler) goTerminatePDN(sess *session.Session, reason string) {
	panicguard.Go(h.log, "online charging release", func() { h.terminatePDN(sess, reason) })
}

// terminatePDN releases a PDN connection for online charging: a Delete
// Bearer Request with the LBI to the access peer (TS 29.274 Table
// 7.2.9.2-1: "all bearers belonging to a PDN connection shall be
// released"), with no Cause — no row of that table covers a charging
// release — then the local release (PFCP deletion, Gy CCR-T with the final
// usage, Gx CCR-T, S6b STR, RADIUS Stop).
func (h *Handler) terminatePDN(sess *session.Session, reason string) {
	if !h.sessions.Remove(sess) {
		return // already released, e.g. by a Delete Session during the CCR
	}
	h.log.Info("PDN connection released by online charging", "imsi", sess.IMSI, "apn", sess.APN, "reason", reason)
	if conn := h.conn_(); conn != nil {
		h.sendPDNRelease(conn, sess, 0)
	}
	h.releaseSession(sess)
}

// afterHandover moves a restricted PDN connection's uplink allow-list to
// the new access leg's Traffic Endpoint; the old leg's rules go with its
// Traffic Endpoint (dataplane.Provisioner.RemoveAccessLeg).
func (h *Handler) creditAfterHandover(sess *session.Session) {
	h.creditMu.Lock()
	cs, ok := h.credits[sess.UPFProvisioned.CPSEID]
	h.creditMu.Unlock()
	if !ok {
		return
	}
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if !cs.restricted {
		return
	}
	var ul []dataplane.AllowRule
	for _, r := range cs.rules {
		if r.Uplink {
			ul = append(ul, r)
		}
	}
	if len(ul) == 0 {
		return
	}
	al, err := h.dataplane.ChangeCredit(context.Background(), dataplane.CreditChange{
		SEID: sess.UPFProvisioned.SEID, InstallAllowList: ul,
		UplinkPDRID: sess.UPFProvisioned.UplinkPDRID, UEIP: sess.UEIP, UEIPv6: sess.UEIPv6,
	})
	if err != nil {
		h.log.Warn("Gy: allow-list could not be moved to the new access — uplink restricted to nothing", "imsi", sess.IMSI, "error", err)
		cs.allow.UplinkPDRs = nil
		return
	}
	cs.allow.UplinkPDRs = al.UplinkPDRs
}

// allowRules builds a restriction's allow-list, in evaluation order (RFC
// 6733 §4.3: "the first matched rule terminating the evaluation"): the
// OCS's Restriction-Filter-Rules, then its Filter-Id lists (RFC 4006
// §5.6: "Explicitly signaled redirect or restrict instructions always
// take precedence over configured ones"), then the APN's
// final_unit_allow_filters (§5.6.3), then — for REDIRECT — the redirect
// server itself when its address is an IP address (the subscriber must be
// able to reach it).
func (h *Handler) allowRules(sess *session.Session, fu *gy.FinalUnit) ([]dataplane.AllowRule, error) {
	var rules []ipfilter.Rule
	if fu != nil {
		for _, s := range fu.RestrictionRules {
			r, err := ipfilter.Parse(s)
			if err != nil {
				// A rule this SMF cannot enforce exactly is left out; the
				// default is to drop (§8.36: "MUST drop all the packets not
				// matching these filters").
				h.log.Warn("Gy: Restriction-Filter-Rule not usable, ignored", "imsi", sess.IMSI, "rule", s, "error", err)
				continue
			}
			rules = append(rules, r)
		}
		cfg := h.finalUnitConfig()
		for _, id := range fu.FilterIDs {
			list, ok := cfg.FilterLists[id]
			if !ok {
				h.log.Warn("Gy: Filter-Id names no configured filter list, ignored", "imsi", sess.IMSI, "filter_id", id)
				continue
			}
			rules = append(rules, list...)
		}
	}
	if apn := h.apns[sess.APN]; apn != nil {
		rules = append(rules, apn.FinalUnitAllowFilters...)
	}
	if fu != nil && fu.Action == gy.FinalUnitRedirect && fu.HasRedirect {
		if a, ok := redirectServerAddr(fu); ok {
			p := netip.PrefixFrom(a, a.BitLen())
			rules = append(rules,
				ipfilter.Rule{Action: ipfilter.Permit, Dir: ipfilter.In, Src: ipfilter.Endpoint{Assigned: true}, Dst: ipfilter.Endpoint{Prefix: p}},
				ipfilter.Rule{Action: ipfilter.Permit, Dir: ipfilter.Out, Src: ipfilter.Endpoint{Prefix: p}, Dst: ipfilter.Endpoint{Assigned: true}})
		}
	}
	return expandRules(rules, sess.UEIP, sess.UEIPv6)
}

// redirectServerAddr is the redirect server's IP address: the address
// itself for the IPv4/IPv6 types, the URL's host when it is an IP literal.
func redirectServerAddr(fu *gy.FinalUnit) (netip.Addr, bool) {
	host := fu.RedirectAddress
	if fu.RedirectAddressType == gy.RedirectAddressURL {
		u, err := url.Parse(fu.RedirectAddress)
		if err != nil {
			return netip.Addr{}, false
		}
		host = u.Hostname()
	} else if fu.RedirectAddressType == gy.RedirectAddressSIPURI {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(host)
	return a.Unmap(), err == nil
}

// expandRules converts IPFilterRules (RFC 6733 §4.3) to allow-list rules
// in TS 29.212 §5.4.2 downlink form: "in" (from the terminal) rules
// become uplink rules, "out" rules downlink ones; the remote end becomes
// the Flow Description's source. Port lists expand to one rule per
// remote/local port range pair. A rule whose terminal end is an address
// that is not this UE's can never match and is left out.
func expandRules(rules []ipfilter.Rule, ueIP, ueIPv6 netip.Addr) ([]dataplane.AllowRule, error) {
	var out []dataplane.AllowRule
	var ul, dl int
	for _, r := range rules {
		local, remote := r.Local(), r.Remote()
		if remote.Assigned {
			continue
		}
		if local.Prefix.IsValid() && !local.Prefix.Contains(ueIP) && !local.Prefix.Contains(ueIPv6) {
			continue
		}
		rports := remote.Ports
		if len(rports) == 0 {
			rports = []ipfilter.PortRange{{}}
		}
		lports := local.Ports
		if len(lports) == 0 {
			lports = []ipfilter.PortRange{{}}
		}
		for _, rp := range rports {
			for _, lp := range lports {
				f := pfcpie.SDFFilter{Protocol: r.Proto, Remote: remote.Prefix,
					RemotePort: rp.Lo, LocalPort: lp.Lo}
				if rp.Hi != rp.Lo {
					f.RemotePortHigh = rp.Hi
				}
				if lp.Hi != lp.Lo {
					f.LocalPortHigh = lp.Hi
				}
				uplink := r.Dir == ipfilter.In
				if uplink {
					ul++
				} else {
					dl++
				}
				if ul > dataplane.MaxAllowRules || dl > dataplane.MaxAllowRules {
					return nil, fmt.Errorf("allow-list longer than %d rules per direction", dataplane.MaxAllowRules)
				}
				out = append(out, dataplane.AllowRule{Uplink: uplink, Permit: r.Action == ipfilter.Permit, Filter: f})
			}
		}
	}
	return out, nil
}
