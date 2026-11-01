// bearer_binding.go is the bearer binding function (audit M-15, TS 23.203
// §6.1.1.4) and the APN-AMBR modification (audit M-3). See
// docs/compliance/m3-m15-apn-ambr-bearer-binding.md.
package gtpc

import (
	"context"
	"fmt"
	"net"
	"reflect"
	"sort"

	"vectorcore-upf/internal/gtpv2/ie"
	"vectorcore-upf/internal/gtpv2/message"
	"vectorcore-upf/internal/gtpv2/tft"
	"vectorcore-upf/internal/panicguard"
	pfcpie "vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/policy"
	"vectorcore-upf/internal/smf/session"
)

// Engineering bounds, not spec values: TFT evaluation precedences given
// to dedicated-bearer packet filters (and the PDR precedences of their
// downlink PDRs) lie in [minFilterPrecedence, maxFilterPrecedence], below
// the default bearer's downlink PDR (200), so a filter always out-ranks
// the default bearer; a rule without a Precedence AVP gets
// defaultFilterPrecedence. A run makes at most maxBindingSteps
// procedures.
const (
	minFilterPrecedence     = 1
	maxFilterPrecedence     = 199
	defaultFilterPrecedence = 150
	maxBindingSteps         = 64
)

// bindBearers starts sess's bearer binding run in the background, or asks
// the running one for another pass (one run per session, which also
// serializes every dedicated-bearer procedure — audit M-16). A run first
// applies a newly authorized APN-AMBR, then creates, modifies and deletes
// dedicated bearers until they match the session's PCC rules.
func (h *Handler) bindBearers(sess *session.Session) {
	if !h.sessions.StartBinding(sess) {
		return
	}
	panicguard.Go(h.log, "bearer binding", func() {
		for {
			h.bindPass(sess)
			if !h.sessions.BindingDone(sess) {
				return
			}
		}
	})
}

func (h *Handler) bindPass(sess *session.Session) {
	defer panicguard.Recover(h.log, "bearer binding pass", "imsi", sess.IMSI)
	if h.sessions.HandedOver(sess) {
		return
	}
	if _, want := h.sessions.APNAMBR(sess); want != nil {
		ok := h.modifyAPNAMBR(sess, *want)
		h.sessions.AppliedAPNAMBR(sess, *want, ok)
	}
	if !h.accessConfigs[sess.AccessType].SupportsDedicatedBearers {
		return
	}
	attempted := map[string]bool{}
	for i := 0; i < maxBindingSteps; i++ {
		rules, failed := h.sessions.PCCRules(sess)
		plan := planBinding(defaultKey(sess), rules, failed, h.sessions.DedicatedBearers(sess))
		if len(plan.fail) > 0 {
			h.log.Warn(sess.AccessType.String()+": PCC rules cannot be bound to a bearer", "imsi", sess.IMSI, "rules", plan.fail)
			h.sessions.FailRules(sess, plan.fail...)
		}
		step := plan.next(attempted)
		if step == nil {
			return
		}
		attempted[step.id()] = true
		switch step.kind {
		case stepDelete:
			h.deleteBearers(sess, step.bearers)
		case stepAdd:
			h.addToBearer(sess, step.bearer, step.add)
		case stepRemove:
			h.removeFromBearer(sess, step.bearer, step.remove)
		case stepCreate:
			h.createBearer(sess, step.key, step.add)
		}
	}
	h.log.Warn(sess.AccessType.String()+": bearer binding stopped after the step limit", "imsi", sess.IMSI)
}

// defaultKey is the default bearer's binding key (its Create Session
// Bearer QoS).
func defaultKey(sess *session.Session) policy.BindingKey {
	q := sess.BearerQoS
	return policy.BindingKey{QCI: q.QCI, PL: q.PL, PCI: q.PCI, PVI: q.PVI}
}

// needsDedicated reports whether r binds to a dedicated bearer: TS 23.203
// §6.1.1.4 binds a rule to the bearer with its QCI and ARP, and the
// default bearer is non-GBR — so a GBR rule, or a non-GBR rule whose QCI
// or ARP differs from the default bearer's. A rule without
// QoS-Information stays on the default bearer.
func needsDedicated(r policy.DynamicRule, def policy.BindingKey) bool {
	if !r.HasQoS || r.QCI == 0 {
		return false
	}
	return r.Key().GBR() || r.Key() != def
}

type stepKind int

const (
	stepDelete stepKind = iota
	stepAdd
	stepRemove
	stepCreate
)

// bindingStep is one procedure toward the planned binding.
type bindingStep struct {
	kind    stepKind
	bearers []session.DedicatedBearer // delete
	bearer  session.DedicatedBearer   // add/remove
	key     policy.BindingKey         // create
	add     []policy.DynamicRule      // add/create
	remove  []session.BoundRule       // remove
}

func (s *bindingStep) id() string {
	switch s.kind {
	case stepDelete:
		ebis := make([]uint8, len(s.bearers))
		for i, b := range s.bearers {
			ebis[i] = b.EBI
		}
		return fmt.Sprintf("delete %v", ebis)
	case stepCreate:
		return fmt.Sprintf("create %+v", s.key)
	default:
		return fmt.Sprintf("%d %d", s.kind, s.bearer.EBI)
	}
}

// bindingPlan is what a binding pass would do: rules that cannot be bound,
// then the steps in order — deletes, then changes of existing bearers,
// then new bearers.
type bindingPlan struct {
	fail  []string
	steps []bindingStep
}

func (p bindingPlan) next(attempted map[string]bool) *bindingStep {
	for i := range p.steps {
		if !attempted[p.steps[i].id()] {
			return &p.steps[i]
		}
	}
	return nil
}

// ruleOrder sorts rules by Precedence (TS 29.212 §5.3.11: "A PCC rule
// with the Precedence AVP with lower value shall be applied before a PCC
// rule with the Precedence AVP with higher value"), rules without one
// last, then by name.
func ruleOrder(rules []policy.DynamicRule) {
	sort.Slice(rules, func(i, j int) bool {
		a, b := rules[i], rules[j]
		if a.HasPrecedence != b.HasPrecedence {
			return a.HasPrecedence
		}
		if a.Precedence != b.Precedence {
			return a.Precedence < b.Precedence
		}
		return a.Name < b.Name
	})
}

func filterCount(rules []policy.DynamicRule) int {
	n := 0
	for _, r := range rules {
		n += len(r.Flows)
	}
	return n
}

// planBinding compares the session's PCC rules with its dedicated bearers.
// Pure: no I/O, so the binding decisions are unit-tested on their own.
func planBinding(def policy.BindingKey, rules []policy.DynamicRule, failed map[string]bool, bearers []session.DedicatedBearer) bindingPlan {
	var plan bindingPlan
	ruleOrder(rules)
	target := map[policy.BindingKey][]policy.DynamicRule{}
	count := map[policy.BindingKey]int{}
	var keys []policy.BindingKey
	for _, r := range rules {
		if failed[r.Name] || !needsDedicated(r, def) {
			continue
		}
		k := r.Key()
		switch {
		case len(r.Flows) == 0:
			// TS 29.274 Table 7.2.3-2: "TFT | M" — a bearer needs at
			// least one packet filter.
			plan.fail = append(plan.fail, r.Name)
			continue
		case count[k]+len(r.Flows) > tft.MaxFilters:
			plan.fail = append(plan.fail, r.Name)
			continue
		}
		if _, ok := target[k]; !ok {
			keys = append(keys, k)
		}
		target[k] = append(target[k], r)
		count[k] += len(r.Flows)
	}

	sort.Slice(bearers, func(i, j int) bool { return bearers[i].EBI < bearers[j].EBI })
	handled := map[policy.BindingKey]bool{}
	var deletes []session.DedicatedBearer
	var changes []bindingStep
	for _, b := range bearers {
		k := b.Key()
		want := target[k]
		if len(want) == 0 || handled[k] {
			deletes = append(deletes, b)
			continue
		}
		handled[k] = true
		wantByName := map[string]policy.DynamicRule{}
		for _, r := range want {
			wantByName[r.Name] = r
		}
		var stale []session.BoundRule
		current := map[string]bool{}
		bound := 0
		for _, br := range b.Rules {
			if w, ok := wantByName[br.Rule.Name]; ok && !current[br.Rule.Name] && reflect.DeepEqual(w, br.Rule) {
				current[br.Rule.Name] = true
				continue
			}
			stale = append(stale, br)
			bound += len(br.FilterIDs)
		}
		var add []policy.DynamicRule
		for _, r := range want {
			if !current[r.Name] {
				add = append(add, r)
			}
		}
		total := 0
		for _, br := range b.Rules {
			total += len(br.FilterIDs)
		}
		switch {
		case len(add) > 0 && total+filterCount(add) <= tft.MaxFilters:
			// Add first: deleting every packet filter would leave an empty
			// TFT (Table 10.5.162: "the number of packet filters shall be
			// greater than 0").
			changes = append(changes, bindingStep{kind: stepAdd, bearer: b, add: add})
		case len(add) > 0 && total-bound > 0:
			// No room: drop the stale filters first, some stay.
			changes = append(changes, bindingStep{kind: stepRemove, bearer: b, remove: stale})
		case len(add) > 0:
			// Every filter is stale and the new ones do not fit beside
			// them: release the bearer, a later pass creates it anew.
			deletes = append(deletes, b)
			handled[k] = false
		case len(stale) > 0:
			changes = append(changes, bindingStep{kind: stepRemove, bearer: b, remove: stale})
		}
	}
	if len(deletes) > 0 {
		plan.steps = append(plan.steps, bindingStep{kind: stepDelete, bearers: deletes})
	}
	plan.steps = append(plan.steps, changes...)
	for _, k := range keys {
		if !handled[k] {
			plan.steps = append(plan.steps, bindingStep{kind: stepCreate, key: k, add: target[k]})
		}
	}
	return plan
}

// bearerQoS sums the bound rules' GBR and MBR (TS 29.212 §4.5.5.3: "For GBR
// bearers the PCEF should set the bearer's GBR to the sum of the GBRs of
// all PCC rules that are active/installed and bound to that GBR bearer"
// and likewise the MBR). A non-GBR bearer's are zero (TS 29.274 §8.15:
// "For non-GBR bearers, both the UL/DL MBR and GBR should be set to
// zero").
func bearerQoS(k policy.BindingKey, rules []policy.DynamicRule) dataplane.DedicatedBearerQoS {
	var q dataplane.DedicatedBearerQoS
	if !k.GBR() {
		return q
	}
	for _, r := range rules {
		if r.HasMBR {
			q.MBRUL, q.MBRDL = q.MBRUL+r.MBRULKbps, q.MBRDL+r.MBRDLKbps
		}
		if r.HasGBR {
			q.GBRUL, q.GBRDL = q.GBRUL+r.GBRULKbps, q.GBRDL+r.GBRDLKbps
		}
	}
	q.HasMBR, q.HasGBR = q.MBRUL != 0 || q.MBRDL != 0, q.GBRUL != 0 || q.GBRDL != 0
	return q
}

func boundRules(b session.DedicatedBearer) []policy.DynamicRule {
	out := make([]policy.DynamicRule, len(b.Rules))
	for i, br := range b.Rules {
		out[i] = br.Rule
	}
	return out
}

// packetFilters assigns TFT packet filter identifiers (lowest free on the
// bearer) and evaluation precedences (unique across the PDN connection,
// Table 10.5.162: "the precedence for the packet filter among all packet
// filters in all TFTs associated with this PDP address") to rules' flows.
// Precedence follows the rule's Precedence AVP (§5.3.11 NOTE 1: "maintain
// the order"), clamped into [min,maxFilterPrecedence]; the order is
// therefore exact for Precedence values up to maxFilterPrecedence.
func packetFilters(rules []policy.DynamicRule, usedIDs, usedPrec map[uint8]bool) ([]session.BoundRule, []tft.Filter, error) {
	var bound []session.BoundRule
	var filters []tft.Filter
	for _, r := range rules {
		br := session.BoundRule{Rule: r}
		cand := defaultFilterPrecedence
		if r.HasPrecedence {
			cand = int(min(max(r.Precedence, minFilterPrecedence), maxFilterPrecedence))
		}
		for _, fl := range r.Flows {
			id := uint8(1)
			for ; id <= tft.MaxFilters && usedIDs[id]; id++ {
			}
			if id > tft.MaxFilters {
				return nil, nil, fmt.Errorf("no free packet filter identifier")
			}
			prec, ok := freePrecedence(cand, usedPrec)
			if !ok {
				return nil, nil, fmt.Errorf("no free packet filter precedence")
			}
			usedIDs[id], usedPrec[prec] = true, true
			br.FilterIDs, br.Precedences = append(br.FilterIDs, id), append(br.Precedences, prec)
			filters = append(filters, tftFilter(id, prec, fl))
		}
		bound = append(bound, br)
	}
	return bound, filters, nil
}

func freePrecedence(cand int, used map[uint8]bool) (uint8, bool) {
	for p := cand; p <= maxFilterPrecedence; p++ {
		if !used[uint8(p)] {
			return uint8(p), true
		}
	}
	for p := cand - 1; p >= minFilterPrecedence; p-- {
		if !used[uint8(p)] {
			return uint8(p), true
		}
	}
	return 0, false
}

func tftFilter(id, prec uint8, f policy.Flow) tft.Filter {
	return tft.Filter{ID: id, Direction: f.Direction, Precedence: prec, HasProtocol: f.HasProtocol, Protocol: f.Protocol,
		Remote: f.Remote, RemotePortLo: f.RemotePortLo, RemotePortHi: f.RemotePortHi, LocalPortLo: f.LocalPortLo, LocalPortHi: f.LocalPortHi}
}

// downlinkFilters projects the bound rules' packet filters that apply to
// downlink traffic onto PFCP SDF Filters (TS 29.244 §8.2.5) — the UPF's
// downlink classification of the bearer; uplink-only filters have no
// downlink PDR.
func downlinkFilters(bound []session.BoundRule) []dataplane.BearerFilter {
	var out []dataplane.BearerFilter
	for _, br := range bound {
		for i, f := range br.Rule.Flows {
			if f.Direction == tft.DirectionUplink {
				continue
			}
			sdf := pfcpie.SDFFilter{Protocol: f.Protocol, Remote: f.Remote,
				RemotePort: f.RemotePortLo, LocalPort: f.LocalPortLo}
			if f.RemotePortHi != f.RemotePortLo {
				sdf.RemotePortHigh = f.RemotePortHi
			}
			if f.LocalPortHi != f.LocalPortLo {
				sdf.LocalPortHigh = f.LocalPortHi
			}
			out = append(out, dataplane.BearerFilter{ID: br.FilterIDs[i], Precedence: uint32(br.Precedences[i]), SDF: sdf})
		}
	}
	return out
}

// usedOnSession returns the packet filter precedences in use on the
// session's dedicated bearers, and the slots taken.
func usedOnSession(bearers []session.DedicatedBearer) (prec map[uint8]bool, slots map[uint8]bool) {
	prec, slots = map[uint8]bool{}, map[uint8]bool{}
	for _, b := range bearers {
		slots[b.Slot] = true
		for _, br := range b.Rules {
			for _, p := range br.Precedences {
				prec[p] = true
			}
		}
	}
	return prec, slots
}

func bearerSlot(b session.DedicatedBearer) dataplane.BearerSlot {
	var ids []uint8
	for _, br := range b.Rules {
		for i, f := range br.Rule.Flows {
			if f.Direction != tft.DirectionUplink {
				ids = append(ids, br.FilterIDs[i])
			}
		}
	}
	return dataplane.BearerSlot{Slot: b.Slot, GBR: b.Key().GBR(), FilterIDs: ids}
}

func ruleNames(rules []policy.DynamicRule) []string {
	out := make([]string, len(rules))
	for i, r := range rules {
		out[i] = r.Name
	}
	return out
}

// peerOf returns the session's S5/S8-C peer and its control TEID.
func (h *Handler) peerOf(sess *session.Session) (*net.UDPAddr, uint32) {
	f := h.sessions.SGWControl(sess)
	return peerAddr(f), f.TEID
}

// marking is a bearer QCI's transport marking (the APN's DSCP-by-QCI, as
// the default bearer's).
func (h *Handler) marking(sess *session.Session, qci uint8) dataplane.Marking {
	if apn, ok := h.apns[sess.APN]; ok {
		if d, ok := apn.Policy.DSCPForQCI(qci); ok {
			return dataplane.Marking{Set: true, DSCP: d}
		}
	}
	return dataplane.Marking{}
}

// createBearer runs the SMF-initiated dedicated bearer activation (TS
// 23.401 §5.4.1; TS 29.274 §7.2.3/§7.2.4) for rules with binding key k.
func (h *Handler) createBearer(sess *session.Session, k policy.BindingKey, rules []policy.DynamicRule) {
	log := h.log.With("imsi", sess.IMSI, "qci", k.QCI, "rules", ruleNames(rules))
	conn := h.conn_()
	apn, ok := h.apns[sess.APN]
	if conn == nil || !ok {
		h.sessions.FailRules(sess, ruleNames(rules)...)
		return
	}
	ctx := context.Background()
	usedPrec, usedSlots := usedOnSession(h.sessions.DedicatedBearers(sess))
	slot := uint8(1)
	for ; slot <= 15 && usedSlots[slot]; slot++ {
	}
	bound, filters, err := packetFilters(rules, map[uint8]bool{}, usedPrec)
	if slot > 15 || err != nil {
		log.Warn("S5/S8-C: no room for another dedicated bearer", "error", err)
		h.sessions.FailRules(sess, ruleNames(rules)...)
		return
	}
	qos := bearerQoS(k, rules)
	mark := h.marking(sess, k.QCI)
	ourF, err := h.dataplane.ProvisionBearer(ctx, dataplane.BearerRules{
		SEID: sess.UPFProvisioned.SEID, Slot: slot, UEIP: sess.UEIP, UEIPv6: sess.UEIPv6,
		NetworkInstance: apn.NetworkInstance, GBR: k.GBR(), QoS: qos, Marking: mark,
		DownlinkFilters: downlinkFilters(bound),
	})
	if err != nil {
		log.Error("S5/S8-C: dedicated bearer UPF provisioning failed", "error", err)
		h.sessions.FailRules(sess, ruleNames(rules)...)
		return
	}
	slotRef := dataplane.BearerSlot{Slot: slot, GBR: k.GBR(), FilterIDs: filterIDsOf(downlinkFilters(bound))}
	chargingID, err := h.chargingID.Alloc()
	if err != nil {
		log.Error("S5/S8-C: dedicated bearer charging ID allocation failed", "error", err)
		_ = h.dataplane.ReleaseBearer(ctx, sess.UPFProvisioned.SEID, slotRef)
		h.sessions.FailRules(sess, ruleNames(rules)...)
		return
	}
	undo := func() {
		_ = h.dataplane.ReleaseBearer(ctx, sess.UPFProvisioned.SEID, slotRef)
		h.chargingID.Free(chargingID)
		h.sessions.FailRules(sess, ruleNames(rules)...)
	}
	tftBytes, err := tft.Encode(tft.OpCreateNewTFT, filters)
	if err != nil {
		log.Error("S5/S8-C: dedicated bearer TFT construction failed", "error", err)
		undo()
		return
	}
	// TS 29.274 Table 7.2.3-2.
	bc := ie.NewBearerContext(0,
		ie.NewEBI(0), // "EPS Bearer ID | M | This IE shall be set to 0."
		ie.NewBearerTFT(tftBytes),
		ie.NewFTEID(1, ie.IFTypeS5S8UPGW, ourF.TEID, ourF.IPv4), // "S5/8-U PGW F-TEID | C | ... | F-TEID | 1"
		ie.NewBearerQoS(k.PCI, k.PL, k.PVI, k.QCI, qos.MBRUL, qos.MBRDL, qos.GBRUL, qos.GBRDL),
		ie.NewChargingID(chargingID), // "Charging Id | C | This IE shall be sent on the S5/S8 interface."
	)
	addr, teid := h.peerOf(sess)
	raw, err := message.MarshalCreateBearerRequest(teid, conn.AllocSeq(), sess.DefaultEBI, bc)
	if err != nil {
		log.Error("S5/S8-C: failed to marshal Create Bearer Request", "error", err)
		undo()
		return
	}
	respRaw, err := conn.Send(ctx, addr, raw)
	if err != nil {
		log.Warn("S5/S8-C: Create Bearer Request failed", "to", addr, "error", err)
		undo()
		return
	}
	ebi, sgwU, err := createBearerResult(respRaw)
	if err != nil {
		log.Info("S5/S8-C: dedicated bearer not created", "error", err)
		undo()
		return
	}
	db := session.DedicatedBearer{
		EBI: ebi, Slot: slot, QCI: k.QCI, PCI: k.PCI, PVI: k.PVI, PL: k.PL,
		GBRUL: qos.GBRUL, GBRDL: qos.GBRDL, MBRUL: qos.MBRUL, MBRDL: qos.MBRDL,
		UplinkFTEID: session.FTEID{TEID: ourF.TEID, IPv4: ourF.IPv4}, ChargingID: chargingID, Rules: bound,
	}
	if sgwU != nil {
		db.SGWUserPlaneFTEID = session.FTEID{TEID: sgwU.TEID, IPv4: sgwU.IPv4}
		if err := h.dataplane.UpdateBearerDownlinkPeer(ctx, sess.UPFProvisioned.SEID, slot, dataplane.FTEID{TEID: sgwU.TEID, IPv4: sgwU.IPv4}, mark); err != nil {
			log.Warn("S5/S8-C: dedicated bearer downlink FAR upgrade failed", "error", err)
		}
	}
	if !h.sessions.PutDedicatedBearer(sess, db) {
		// Released or handed over meanwhile (audit F-16).
		_ = h.dataplane.ReleaseBearer(ctx, sess.UPFProvisioned.SEID, slotRef)
		h.chargingID.Free(chargingID)
		return
	}
	log.Info("S5/S8-C: dedicated bearer created", "ebi", ebi, "slot", slot, "filters", len(filters))
}

func filterIDsOf(fs []dataplane.BearerFilter) []uint8 {
	out := make([]uint8, len(fs))
	for i, f := range fs {
		out[i] = f.ID
	}
	return out
}

// createBearerResult reads a Create Bearer Response: the EBI the MME
// assigned and the S5/8-U SGW F-TEID (Table 7.2.4-2, instance 2), or why
// the bearer was not created.
func createBearerResult(raw []byte) (uint8, *ie.FTEID, error) {
	hdr, ies, err := message.Parse(raw)
	if err != nil {
		return 0, nil, fmt.Errorf("malformed Create Bearer Response: %w", err)
	}
	resp, err := message.ParseCreateBearerResponse(hdr, ies)
	if err != nil {
		return 0, nil, fmt.Errorf("invalid Create Bearer Response: %w", err)
	}
	if cause, _ := resp.Cause.CauseValue(); cause != ie.CauseRequestAccepted && cause != ie.CauseRequestAcceptedPartially {
		return 0, nil, fmt.Errorf("rejected by the peer: cause %d", cause)
	}
	if len(resp.BearerContexts) == 0 {
		return 0, nil, fmt.Errorf("the Create Bearer Response has no Bearer Context")
	}
	children, err := resp.BearerContexts[0].ChildIEs()
	if err != nil {
		return 0, nil, fmt.Errorf("malformed Bearer Context: %w", err)
	}
	if bcCause, _ := ie.FindFirst(children, ie.TypeCause).CauseValue(); bcCause != ie.CauseRequestAccepted {
		return 0, nil, fmt.Errorf("bearer rejected by the peer: cause %d", bcCause)
	}
	ebi, err := ie.FindFirst(children, ie.TypeEBI).EBIValue()
	if err != nil {
		return 0, nil, fmt.Errorf("the Bearer Context EBI: %w", err)
	}
	var sgwU *ie.FTEID
	if f := ie.FindInstance(children, ie.TypeFTEID, 2); f != nil {
		if v, err := f.FTEIDValue(); err == nil && v.IPv4.IsValid() {
			sgwU = &v
		}
	}
	return ebi, sgwU, nil
}

// updateBearer sends one Update Bearer Request (TS 29.274 §7.2.15) for a
// dedicated bearer — a TFT change and, if qos is non-nil, its new Bearer
// QoS — and reports whether the peer accepted it.
func (h *Handler) updateBearer(sess *session.Session, b session.DedicatedBearer, tftBytes []byte, qos *dataplane.DedicatedBearerQoS) error {
	children := []*ie.IE{ie.NewEBI(b.EBI)}
	if tftBytes != nil {
		// Table 7.2.15-2: "TFT | C | ... if message relates to Bearer
		// Modification and TFT change."
		children = append(children, ie.NewBearerTFT(tftBytes))
	}
	if qos != nil {
		// "Bearer Level QoS | C | ... if QoS modification is requested".
		children = append(children, ie.NewBearerQoS(b.PCI, b.PL, b.PVI, b.QCI, qos.MBRUL, qos.MBRDL, qos.GBRUL, qos.GBRDL))
	}
	return h.sendUpdateBearer(sess, b.EBI, ie.NewBearerContext(0, children...))
}

// sendUpdateBearer sends an Update Bearer Request with one Bearer Context
// for ebi and the session's APN-AMBR (Table 7.2.15-1: "Aggregate Maximum
// Bit Rate (APN-AMBR) | M"), and checks the Update Bearer Response (Tables
// 7.2.16-1/-2).
func (h *Handler) sendUpdateBearer(sess *session.Session, ebi uint8, bc *ie.IE) error {
	cur, _ := h.sessions.APNAMBR(sess)
	return h.sendUpdateBearerAMBR(sess, ebi, bc, cur)
}

func (h *Handler) sendUpdateBearerAMBR(sess *session.Session, ebi uint8, bc *ie.IE, ambr *policy.AMBR) error {
	conn := h.conn_()
	if conn == nil {
		return fmt.Errorf("no GTPv2-C connection")
	}
	var a policy.AMBR
	if ambr != nil {
		a = *ambr
	}
	addr, teid := h.peerOf(sess)
	raw, err := message.MarshalUpdateBearerRequest(teid, conn.AllocSeq(), ie.NewAMBR(clampKbps(a.UL), clampKbps(a.DL)), bc)
	if err != nil {
		return err
	}
	respRaw, err := conn.Send(context.Background(), addr, raw)
	if err != nil {
		return fmt.Errorf("sending the Update Bearer Request: %w", err)
	}
	hdr, ies, err := message.Parse(respRaw)
	if err != nil {
		return fmt.Errorf("malformed Update Bearer Response: %w", err)
	}
	resp, err := message.ParseUpdateBearerResponse(hdr, ies)
	if err != nil {
		return fmt.Errorf("invalid Update Bearer Response: %w", err)
	}
	cause, _ := resp.Cause.CauseValue()
	if cause != ie.CauseRequestAccepted && cause != ie.CauseRequestAcceptedPartially {
		return fmt.Errorf("the Update Bearer Request was rejected: cause %d", cause)
	}
	// Table 7.2.16-2: each Bearer Context "Cause | M | This IE Indicates
	// if the bearer handling was successful". An answer without our
	// bearer's context is taken at its message cause.
	for _, rbc := range resp.BearerContexts {
		ch, err := rbc.ChildIEs()
		if err != nil {
			continue
		}
		if e, err := ie.FindFirst(ch, ie.TypeEBI).EBIValue(); err != nil || e != ebi {
			continue
		}
		if c, _ := ie.FindFirst(ch, ie.TypeCause).CauseValue(); c != ie.CauseRequestAccepted {
			return fmt.Errorf("the Update Bearer Request was rejected for EBI %d: cause %d", ebi, c)
		}
	}
	return nil
}

// clampKbps fits a kbps value into the AMBR IE's 32-bit field (TS 29.274
// §8.7 Figure 8.7-1).
func clampKbps(v uint64) uint32 {
	if v > 1<<32-1 {
		return 1<<32 - 1
	}
	return uint32(v)
}

// addToBearer binds more rules to an existing dedicated bearer: their
// downlink filters on the UPF first, then the Update Bearer Request with
// "Add packet filters to existing TFT" and, for a GBR bearer, the new sums
// (TS 23.401 §5.4.2.1). A rejection takes the filters off the UPF again
// and marks the rules failed.
func (h *Handler) addToBearer(sess *session.Session, b session.DedicatedBearer, rules []policy.DynamicRule) {
	log := h.log.With("imsi", sess.IMSI, "ebi", b.EBI, "rules", ruleNames(rules))
	ctx := context.Background()
	usedPrec, _ := usedOnSession(h.sessions.DedicatedBearers(sess))
	usedIDs := map[uint8]bool{}
	for _, br := range b.Rules {
		for _, id := range br.FilterIDs {
			usedIDs[id] = true
		}
	}
	bound, filters, err := packetFilters(rules, usedIDs, usedPrec)
	if err != nil {
		log.Warn("S5/S8-C: no room on the dedicated bearer", "error", err)
		h.sessions.FailRules(sess, ruleNames(rules)...)
		return
	}
	k := b.Key()
	newQoS := bearerQoS(k, append(boundRules(b), rules...))
	var qosPtr *dataplane.DedicatedBearerQoS
	if k.GBR() {
		qosPtr = &newQoS
	}
	dl := downlinkFilters(bound)
	change := dataplane.BearerChange{SEID: sess.UPFProvisioned.SEID, Slot: b.Slot, UEIP: sess.UEIP, UEIPv6: sess.UEIPv6, GBR: k.GBR(), AddFilters: dl, QoS: qosPtr}
	if err := h.dataplane.ModifyBearer(ctx, change); err != nil {
		log.Error("S5/S8-C: dedicated bearer UPF modification failed", "error", err)
		h.sessions.FailRules(sess, ruleNames(rules)...)
		return
	}
	tftBytes, err := tft.Encode(tft.OpAddFilters, filters)
	if err == nil {
		err = h.updateBearer(sess, b, tftBytes, qosPtr)
	}
	if err != nil {
		log.Info("S5/S8-C: rules not added to the dedicated bearer", "error", err)
		oldQoS := bearerQoS(k, boundRules(b))
		undo := dataplane.BearerChange{SEID: change.SEID, Slot: b.Slot, GBR: k.GBR(), RemoveFilterIDs: filterIDsOf(dl)}
		if k.GBR() {
			undo.QoS = &oldQoS
		}
		_ = h.dataplane.ModifyBearer(ctx, undo)
		h.sessions.FailRules(sess, ruleNames(rules)...)
		return
	}
	b.Rules = append(b.Rules, bound...)
	b.GBRUL, b.GBRDL, b.MBRUL, b.MBRDL = newQoS.GBRUL, newQoS.GBRDL, newQoS.MBRUL, newQoS.MBRDL
	if !h.sessions.PutDedicatedBearer(sess, b) {
		return
	}
	log.Info("S5/S8-C: rules added to the dedicated bearer", "filters", len(filters))
}

// removeFromBearer unbinds rules from a dedicated bearer that keeps others:
// the Update Bearer Request with "Delete packet filters from existing TFT"
// and the new sums, then their downlink filters off the UPF ("Upon
// deactivation or removal of a PCC rule, the PCEF shall free the resources
// reserved for that PCC rule", TS 29.212 §4.5.5.3).
func (h *Handler) removeFromBearer(sess *session.Session, b session.DedicatedBearer, remove []session.BoundRule) {
	log := h.log.With("imsi", sess.IMSI, "ebi", b.EBI)
	gone := map[uint8]bool{}
	var ids, dlIDs []uint8
	for _, br := range remove {
		for i, id := range br.FilterIDs {
			gone[id] = true
			ids = append(ids, id)
			if br.Rule.Flows[i].Direction != tft.DirectionUplink {
				dlIDs = append(dlIDs, id)
			}
		}
	}
	var keep []session.BoundRule
	for _, br := range b.Rules {
		if len(br.FilterIDs) > 0 && gone[br.FilterIDs[0]] {
			continue
		}
		keep = append(keep, br)
	}
	k := b.Key()
	kept := session.DedicatedBearer{Rules: keep}
	newQoS := bearerQoS(k, boundRules(kept))
	var qosPtr *dataplane.DedicatedBearerQoS
	if k.GBR() {
		qosPtr = &newQoS
	}
	tftBytes, err := tft.EncodeDelete(ids)
	if err == nil {
		err = h.updateBearer(sess, b, tftBytes, qosPtr)
	}
	if err != nil {
		log.Warn("S5/S8-C: packet filters not removed from the dedicated bearer", "error", err)
		return
	}
	if err := h.dataplane.ModifyBearer(context.Background(), dataplane.BearerChange{SEID: sess.UPFProvisioned.SEID, Slot: b.Slot, GBR: k.GBR(), RemoveFilterIDs: dlIDs, QoS: qosPtr}); err != nil {
		log.Error("S5/S8-C: dedicated bearer UPF modification failed", "error", err)
	}
	b.Rules = keep
	b.GBRUL, b.GBRDL, b.MBRUL, b.MBRDL = newQoS.GBRUL, newQoS.GBRDL, newQoS.MBRUL, newQoS.MBRDL
	h.sessions.PutDedicatedBearer(sess, b)
	log.Info("S5/S8-C: rules removed from the dedicated bearer", "filters", len(ids))
}

// deleteBearers runs the PDN GW initiated bearer deactivation (TS 23.401
// §5.4.4.1) for dedicated bearers: one Delete Bearer Request with their
// EBIs (TS 29.274 Table 7.2.9.2-1, "EPS Bearer IDs ... | EBI | 1"). A
// bearer the peer deleted or no longer knows ("Context not found") is
// released locally; one it refused stays.
func (h *Handler) deleteBearers(sess *session.Session, bearers []session.DedicatedBearer) {
	conn := h.conn_()
	if conn == nil || len(bearers) == 0 {
		return
	}
	ebis := make([]uint8, len(bearers))
	for i, b := range bearers {
		ebis[i] = b.EBI
	}
	log := h.log.With("imsi", sess.IMSI, "ebis", ebis)
	addr, teid := h.peerOf(sess)
	raw, err := message.MarshalDeleteBearerRequest(teid, conn.AllocSeq(), ebis...)
	if err != nil {
		log.Error("S5/S8-C: failed to marshal Delete Bearer Request", "error", err)
		return
	}
	respRaw, err := conn.Send(context.Background(), addr, raw)
	if err != nil {
		log.Warn("S5/S8-C: Delete Bearer Request failed", "error", err)
		return
	}
	hdr, ies, err := message.Parse(respRaw)
	if err != nil {
		log.Warn("S5/S8-C: Delete Bearer Response malformed", "error", err)
		return
	}
	resp, err := message.ParseDeleteBearerResponse(hdr, ies)
	if err != nil {
		log.Warn("S5/S8-C: Delete Bearer Response invalid", "error", err)
		return
	}
	cause, _ := resp.Cause.CauseValue()
	perBearer := map[uint8]uint8{}
	for _, rbc := range resp.BearerContexts {
		ch, err := rbc.ChildIEs()
		if err != nil {
			continue
		}
		if e, err := ie.FindFirst(ch, ie.TypeEBI).EBIValue(); err == nil {
			c, _ := ie.FindFirst(ch, ie.TypeCause).CauseValue()
			perBearer[e] = c
		}
	}
	for _, b := range bearers {
		c, ok := perBearer[b.EBI]
		if !ok {
			c = cause
		}
		if c != ie.CauseRequestAccepted && c != ie.CauseRequestAcceptedPartially && c != ie.CauseContextNotFound {
			log.Warn("S5/S8-C: dedicated bearer deletion refused", "ebi", b.EBI, "cause", c)
			continue
		}
		h.releaseBearerLocal(sess, b.EBI)
	}
	log.Info("S5/S8-C: dedicated bearers deleted")
}

// releaseBearerLocal forgets dedicated bearer ebi of sess and frees its
// UPF rules and Charging ID, without signalling.
func (h *Handler) releaseBearerLocal(sess *session.Session, ebi uint8) {
	b, ok := h.sessions.RemoveDedicatedBearer(sess, ebi)
	if !ok {
		return
	}
	if err := h.dataplane.ReleaseBearer(context.Background(), sess.UPFProvisioned.SEID, bearerSlot(b)); err != nil {
		h.log.Warn(sess.AccessType.String()+": dedicated bearer UPF release failed", "imsi", sess.IMSI, "ebi", ebi, "error", err)
	}
	h.chargingID.Free(b.ChargingID)
}

// modifyAPNAMBR applies a newly authorized APN-AMBR (audit M-3): TS 23.401
// §5.4.2.1 "PDN GW initiated bearer modification ... to modify the
// APN-AMBR" — an Update Bearer Request whose one Bearer Context is the
// default bearer ("For APN-AMBR, the EPS bearer identity must refer to a
// non-GBR bearer"; Table 7.2.15-1: "If there is no QoS/TFT modification,
// only one IE with this type and instance value shall be included"), then,
// once the access accepted it, the UPF's APN-AMBR QER. On failure the old
// value stays (TS 29.212 §4.5.5.7: "the PCEF shall retain the existing QoS
// per APN without any modification").
func (h *Handler) modifyAPNAMBR(sess *session.Session, a policy.AMBR) bool {
	log := h.log.With("imsi", sess.IMSI, "apn_ambr_ul", a.UL, "apn_ambr_dl", a.DL)
	if err := h.sendUpdateBearerAMBR(sess, sess.DefaultEBI, ie.NewBearerContext(0, ie.NewEBI(sess.DefaultEBI)), &a); err != nil {
		log.Warn(sess.AccessType.String()+": APN-AMBR modification not accepted by the access — keeping the current one", "error", err)
		return false
	}
	q := dataplane.SessionQoS{HasMBR: true, MBRUL: a.UL, MBRDL: a.DL}
	if err := h.dataplane.UpdateDefaultBearerQoS(context.Background(), sess.UPFProvisioned.SEID, q); err != nil {
		log.Error(sess.AccessType.String()+": APN-AMBR QER update failed", "error", err)
		return false
	}
	log.Info(sess.AccessType.String() + ": APN-AMBR modified")
	return true
}
