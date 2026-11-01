package bpf

import (
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"sync"

	pfcpie "vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/upf/pfcpserver"
)

// Compiler translates PFCP session PDR/FAR state (internal/upf/pfcpserver,
// the authoritative policy model per rule C21) into XDPDataplane UL/DL map
// entries. It implements pfcpserver.DataplaneCompiler.
//
// PFCP Apply Action -> BPF action (TS 29.244 Rel-15 §8.2.26, already cited
// in docs/compliance/phase3-pfcp-layer.md): FORW(0x02) -> ActionForward;
// DROP(0x01) or anything else -> ActionDrop (fail safe: an unrecognized or
// unset Apply Action must never silently fall through to forwarding).
//
// PFCP Source Interface (§8.2.2/Table 8.2.2-1) -> direction: Access(0) with
// a non-zero LocalTEID is an uplink PDR (keyed into upf_ul_map by TEID);
// Core(1) with a valid UE IP Address is a downlink PDR (keyed into
// upf_dl_map by that IP). This is exactly the two-PDR shape
// internal/smf/dataplane.PFCPProvisioner constructs (Stage A Phase 3) —
// this compiler does not invent any additional PDR/FAR shape.
//
// Rule-counter IDs (audit H-7): every installed PDR gets a counter ID from
// this compiler's own allocator, unique for as long as the PDR is
// installed and freed only once no installed rule references it — not a
// hash of (UP-SEID, PDR ID), which collides at scale and made unrelated
// sessions share (and delete) each other's byte counters. CounterID
// exposes the mapping to the stats readers (metrics, URR polling).
//
// Stale-rule removal (audit H-2): the compiler remembers what it installed
// per session and, on UpdateSession, removes UL/DL entries that the new
// PDR set no longer produces (e.g. a dedicated bearer's Remove PDR) — BPF
// state stays a projection of the current PFCP state (rule C21). Map keys
// are owned by the session that installed them: the UPF frees a removed
// PDR's TEID immediately and the SMF re-uses UE IPs, so another session
// may already have installed the same key; only its owner may remove it.
type Compiler struct {
	dp          ruleMaps
	localGTPUIP netip.Addr // this UPF's own S5/S8-U GTP-U address, used as the downlink outer src IP
	log         *slog.Logger

	mu       sync.Mutex
	sessions map[uint64]*installedSession // by UP-SEID
	ulOwner  map[uint32]uint64            // UL map key (TEID) -> owning UP-SEID
	dlOwner  map[dlKey]uint64             // DL/DL6 map key -> owning UP-SEID
	counters counterAllocator
	// qerSlots allocates upf_qer_map keys (audit M-3/M-15): one per
	// (session, QER ID, direction) whose QER has an MBR.
	qerSlots counterAllocator
}

// ruleMaps is the subset of *XDPDataplane the compiler programs — an
// interface so the allocation/diff logic is unit-testable without loading
// BPF (which this project's CI/LXC environments cannot do).
type ruleMaps interface {
	InstallULRule(teid uint32, ueIPv4, ueIPv6 netip.Addr, action uint8, counterID uint32, qer QER, filters FilterSetRef) error
	RemoveULRule(teid uint32) error
	InstallDLRule(ueIP netip.Addr, filter DLFilter, sgwTEID uint32, sgwIP, localIP netip.Addr, action uint8, counterID uint32, qer QER, innerDSCPEnabled bool, innerDSCPValue uint8, filters FilterSetRef) error
	RemoveDLRule(ueIP netip.Addr, filter DLFilter) error
	InstallDL6Rule(ueIP netip.Addr, filter DLFilter, sgwTEID uint32, sgwIP, localIP netip.Addr, action uint8, counterID uint32, qer QER, innerDSCPEnabled bool, innerDSCPValue uint8, filters FilterSetRef) error
	RemoveDL6Rule(ueIP netip.Addr, filter DLFilter) error
	InstallFilter(setID, idx uint32, f Filter) error
	RemoveFilter(setID, idx uint32) error
	InitStats(counterID uint32) error
	RemoveStats(counterID uint32) error
	InstallQER(slot, mbrKbps uint32) error
	RemoveQER(slot uint32) error
}

// installedSession is what the compiler last installed for one session.
type installedSession struct {
	counterIDs map[uint16]uint32 // PDR ID -> counter ID
	plan       sessionPlan
	// filterSets (audit C-4) is how many entries each allow-list set has
	// installed, by set ID. A rule's set ID is its own PDR's counter ID,
	// unique while the PDR is installed.
	filterSets map[uint32]uint32
	// qerSlots (audit M-3/M-15) is the shared bucket slot of each of the
	// session's MBR-carrying QERs, per direction, with the MBR installed
	// in it.
	qerSlots map[qerKey]installedQER
}

// qerKey identifies one QER's policer for one direction: TS 29.244 §5.4.4
// "The same QER may be associated to UL and DL PDRs", with an MBR "for
// the uplink and/or downlink" (§8.2.8), so each direction has its own
// bucket.
type qerKey struct {
	qerID    uint32
	downlink bool
}

type installedQER struct {
	slot    uint32
	mbrKbps uint32
}

// dlKey identifies one downlink map entry (the BPF key is ue_ip +
// protocol + remote_port, in the v4 or v6 map).
type dlKey struct {
	ueIP       netip.Addr
	isV6       bool
	protocol   uint8
	remotePort uint16
}

func (op dlOp) key() dlKey {
	return dlKey{ueIP: op.ueIP, isV6: op.isV6, protocol: op.filter.Protocol, remotePort: op.filter.RemotePort}
}

// counterAllocator hands out non-zero rule-counter IDs, re-using freed
// ones. 0 is never allocated, so CounterID can return 0 for "none".
type counterAllocator struct {
	next uint32
	free []uint32
}

func (a *counterAllocator) alloc() uint32 {
	if n := len(a.free); n > 0 {
		id := a.free[n-1]
		a.free = a.free[:n-1]
		return id
	}
	a.next++
	return a.next
}

func (a *counterAllocator) release(id uint32) { a.free = append(a.free, id) }

// NewCompiler creates a rule compiler for dp. localGTPUIP is this UPF's own
// S5/S8-U GTP-U address (the same address advertised as Node ID / F-TEID
// over PFCP — see internal/upf/pfcpserver.New's nodeIP).
func NewCompiler(dp *XDPDataplane, localGTPUIP netip.Addr, log *slog.Logger) *Compiler {
	return newCompiler(dp, localGTPUIP, log)
}

func newCompiler(dp ruleMaps, localGTPUIP netip.Addr, log *slog.Logger) *Compiler {
	return &Compiler{
		dp: dp, localGTPUIP: localGTPUIP, log: log,
		sessions: make(map[uint64]*installedSession),
		ulOwner:  make(map[uint32]uint64),
		dlOwner:  make(map[dlKey]uint64),
	}
}

func (c *Compiler) InstallSession(sess *pfcpserver.Session) error {
	return c.sync(sess)
}

func (c *Compiler) UpdateSession(sess *pfcpserver.Session) error {
	return c.sync(sess)
}

// RemoveSession removes everything the compiler installed for sess and
// frees its counter IDs. It works from the compiler's own record, not from
// sess's current PDRs, so nothing installed earlier is left behind.
func (c *Compiler) RemoveSession(sess *pfcpserver.Session) error {
	if sess == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	st, ok := c.sessions[sess.UPSEID]
	if !ok {
		return nil
	}
	delete(c.sessions, sess.UPSEID)
	var errs errRecorder
	c.removeOps(sess.UPSEID, st.plan.ul, st.plan.dl, &errs)
	for set, n := range st.filterSets {
		c.removeFilters(set, 0, n, &errs)
	}
	for _, id := range st.counterIDs {
		errs.record(c.dp.RemoveStats(id))
		c.counters.release(id)
	}
	for _, q := range st.qerSlots {
		errs.record(c.dp.RemoveQER(q.slot))
		c.qerSlots.release(q.slot)
	}
	return errs.err()
}

// CounterID returns the rule-counter ID currently assigned to (upSEID,
// pdrID), or 0 if that PDR has no installed rule. It has the shape of
// pfcpserver.RuleCounterIDFunc and upfmetrics.RuleCounterIDFunc.
func (c *Compiler) CounterID(upSEID uint64, pdrID uint16) uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if st, ok := c.sessions[upSEID]; ok {
		return st.counterIDs[pdrID]
	}
	return 0
}

// ulOp and dlOp are the pure, dp-independent result of compiling one PDR —
// exactly what would be installed or removed, with no BPF map I/O. Kept
// separate from Compiler.apply so the compilation logic (direction
// classification, PFCP Apply Action -> BPF action, counter ID derivation,
// the uplink-anti-spoof-IP cross-PDR lookup) is unit-testable without a
// loaded XDPDataplane.
type ulOp struct {
	pdrID uint16
	teid  uint32
	// ueIP/ueIPv6 (Stage E Phase 13b) are the anti-spoof addresses bound
	// to this uplink TEID — a dual-stack (IPv4v6) bearer has both valid
	// simultaneously, since one TEID can carry either family's inner
	// traffic (see sessionUEIPs). Either may be the zero Addr if the
	// session has no address of that family.
	ueIP      netip.Addr
	ueIPv6    netip.Addr
	action    uint8
	counterID uint32
	qer       QER
	// qers are the MBR-carrying QERs qer.Slots is filled from (audit
	// M-3/M-15), resolved to slots by Compiler.sync.
	qers []qerRef
	// filters is the rule's allow-list (audit C-4), in evaluation order:
	// the SDF-filtered PDRs on the same TEID that take precedence over
	// this PDR. Counter IDs are filled in by Compiler.sync.
	filters []plannedFilter
}

// plannedFilter is one allow-list entry and the PDR it projects.
type plannedFilter struct {
	pdrID  uint16
	filter Filter
	qers   []qerRef // filter.QER.Slots' source, see ulOp.qers
}

// qerRef is one MBR-carrying QER a rule is policed by.
type qerRef struct {
	key     qerKey
	mbrKbps uint32
}

type dlOp struct {
	pdrID uint16
	ueIP  netip.Addr
	// isV6 (Stage E Phase 13b) selects which BPF map/Install function
	// this op targets — ueIP holds either the IPv4 or the IPv6 address,
	// never both; a dual-stack PDR compiles to two separate dlOps (see
	// planSession), matching the two independent BPF maps
	// (upf_dl_map/upf_dl6_map) this project uses rather than a variable-
	// length key.
	isV6             bool
	filter           DLFilter
	sgwTEID          uint32
	sgwIP            netip.Addr
	localIP          netip.Addr
	action           uint8
	counterID        uint32
	qer              QER
	qers             []qerRef // see ulOp.qers
	innerDSCPEnabled bool
	innerDSCPValue   uint8
	filters          []plannedFilter // see ulOp.filters
}

type sessionPlan struct {
	ul []ulOp
	dl []dlOp
	// skipped records PDRs that matched neither the known uplink nor
	// downlink shape, for logging by the caller (kept out of this pure
	// function's signature otherwise).
	skipped []uint16
}

// sessionUEIPs finds the UE IPv4/IPv6 addresses bound to this session —
// present on the downlink PDR's UE IP Address match, per the Phase 3
// provisioner's PDR 2 (Stage E Phase 13b: that same PDR now carries both
// families for a dual-stack session, see pfcpserver.PDR.UEIP/UEIPv6's own
// doc comments). Used to populate the uplink rule's anti-spoofing check,
// since the uplink PDR itself (PDR 1, Source Interface=Access) carries no
// UE IP in its own PFCP representation — this reads information already
// present in the authoritative session state (a different PDR in the
// same session), it does not add a new PFCP-level concept (see
// docs/compliance/phase4-xdp-ebpf-dataplane.md).
func sessionUEIPs(sess *pfcpserver.Session) (v4, v6 netip.Addr) {
	for _, pdr := range sess.PDRs {
		if pdr.UEIP.IsValid() {
			v4 = pdr.UEIP
		}
		if pdr.UEIPv6.IsValid() {
			v6 = pdr.UEIPv6
		}
	}
	return v4, v6
}

func actionFromApply(applyAction uint8) uint8 {
	if applyAction&pfcpie.ApplyActionFORW != 0 {
		return ActionForward
	}
	return ActionDrop // DROP, or unrecognized/unset — fail safe, never silently forward
}

// qerFor resolves the BPF QER to compile for pdr, from sess's authoritative
// QER state, and the MBR-carrying QERs whose shared buckets police it
// (audit M-3/M-15; Compiler.sync turns them into qer.Slots). A PDR with no
// associated QER (or only references to QERs that weren't found — should
// not happen post-validation, but fail open rather than panic) compiles to
// an always-open, unlimited, unmarked QER — i.e. exactly Stage A's
// pre-Phase-7 behavior, so a session with no QER concept at all (e.g. a
// test double) is unaffected.
//
// Gate Status and MBR are both per-direction in the wire IE ("in the
// uplink and/or downlink directions" — TS 29.244 §8.2.7's Gate Status
// description; §8.2.8's MBR is likewise a UL/DL pair). Each PDR is already
// direction-specific (an uplink PDR only ever produces an ulOp, a
// downlink PDR only ever produces a dlOp), so only the matching UL or DL
// component of each QER applies to it. With several QERs (Table
// 7.5.2.2-1: "a list of QERs to be associated to the PDR") every one
// applies: the gate is open only if all are, and each MBR polices.
func qerFor(sess *pfcpserver.Session, pdr *pfcpserver.PDR) (QER, []qerRef) {
	out := QER{GateOpen: true}
	var refs []qerRef
	downlink := pdr.SourceInterface == pfcpie.InterfaceCore
	for _, id := range pdr.QERIDs {
		q := sess.QERs[id]
		if q == nil {
			continue
		}
		gate := q.Gate.UL
		if downlink {
			gate = q.Gate.DL
		}
		if gate != pfcpie.GateOpen {
			out.GateOpen = false
		}
		if !q.HasMBR {
			continue
		}
		mbr := q.MBR.UL
		if downlink {
			mbr = q.MBR.DL
		}
		if mbr == 0 {
			continue // no limit in this direction
		}
		refs = append(refs, qerRef{key: qerKey{qerID: id, downlink: downlink}, mbrKbps: uint32(mbr)})
	}
	return out, refs
}

// sessionHasHeaderEnrichment reports whether any of sess's FARs carries
// Header Enrichment content. Header Enrichment is UL-only per TS 29.244
// §5.2.3/§8.2.67 — the SMF only ever attaches it to a session's uplink
// FAR — but Stage F Phase 14c also needs the session's *downlink* rule to
// compile to ActionEnrich, so the origin's responses on the same TCP
// connection can be diverted to the same proxy for ACK-number adjustment
// (see internal/upf/enrichrunner's Runner.handleDownlink). This is a
// derived consequence of the session's own PFCP-provisioned uplink FAR
// content, computed fresh from sess.FARs on every compile — never an
// independently invented or separately-stored signal (rule C21).
func sessionHasHeaderEnrichment(sess *pfcpserver.Session) bool {
	for _, far := range sess.FARs {
		if far.HasHeaderEnrichment {
			return true
		}
	}
	return false
}

// effectiveFAR is the FAR pdr's traffic currently gets. Normally its own
// FAR; once its URR has exhausted its Volume Quota (pfcpserver.URR.
// QuotaExhausted, PFCP-level state per rule C21), TS 29.244 Rel-15
// §5.2.2.2.1 applies: the Volume Quota requests "the UP function to stop
// forwarding packets ... when the measured traffic reaches the quota",
// unless a FAR ID for Quota Action names "the substitute FAR the UP
// function shall apply, for the traffic identified by the PDR to which
// the URR is associated, when exhausting any of these quotas" (audit
// C-4). stopped reports the exhausted case with no substitute FAR.
func effectiveFAR(sess *pfcpserver.Session, pdr *pfcpserver.PDR) (far *pfcpserver.FAR, stopped bool) {
	far = sess.FARs[pdr.FARID]
	if pdr.URRID == 0 {
		return far, false
	}
	u := sess.URRs[pdr.URRID]
	if u == nil || !u.QuotaExhausted {
		return far, false
	}
	if qa := sess.FARs[u.QuotaActionFARID]; u.QuotaActionFARID != 0 && qa != nil {
		return qa, false
	}
	return nil, true
}

// redirectable reports whether a FAR's Redirect Information can be
// enforced by internal/upf/redirect, which answers HTTP with a redirect to
// a URL or an IP address (TS 29.244 Table 8.2.20-1). A SIP URI cannot be
// reached by an HTTP redirect, so such a FAR's traffic is dropped — RFC
// 4006 §5.6.2 asks for the redirect only "if possible".
func redirectable(far *pfcpserver.FAR) bool {
	switch far.Redirect.AddressType {
	case pfcpie.RedirectAddressURL, pfcpie.RedirectAddressIPv4, pfcpie.RedirectAddressIPv6, pfcpie.RedirectAddressIPv4AndIPv6:
		return true
	}
	return false
}

// keyExpressible reports whether an SDF filter fits the downlink map key
// (protocol + one remote port, Stage B Phase 8): no remote address, no
// port range, no local port.
func keyExpressible(f pfcpie.SDFFilter) bool {
	return f.Protocol != 0 && f.RemotePort != 0 && !f.Remote.IsValid() &&
		f.RemotePortHigh == 0 && f.LocalPort == 0 && f.LocalPortHigh == 0
}

// filterFor builds the allow-list entry for an SDF-filtered PDR (audit
// C-4). TS 29.244 §5.2.1A.2A: the Flow Description is in downlink form
// for both directions ("source" = remote, "destination" = UE end, TS
// 29.212 §5.4.2), so it maps directly to the remote/local match fields.
// A FORW FAR forwards (downlink: toward its Outer Header Creation peer);
// anything else drops.
func filterFor(sess *pfcpserver.Session, pdr *pfcpserver.PDR, downlink bool) (Filter, []qerRef) {
	sdf := pdr.SDFFilter
	f := Filter{
		Remote: sdf.Remote, Protocol: sdf.Protocol, Action: ActionDrop,
		RemotePortLo: 0, RemotePortHi: 0xFFFF, LocalPortLo: 0, LocalPortHi: 0xFFFF,
	}
	// Audit M-15: the filter PDR's own QERs and marking (a dedicated
	// bearer's SDF filter listed on the default bearer's rule is policed
	// and marked as its own bearer).
	var refs []qerRef
	f.QER, refs = qerFor(sess, pdr)
	if sdf.RemotePort != 0 {
		f.RemotePortLo, f.RemotePortHi = sdf.RemotePort, sdf.RemotePort
		if sdf.RemotePortHigh != 0 {
			f.RemotePortHi = sdf.RemotePortHigh
		}
	}
	if sdf.LocalPort != 0 {
		f.LocalPortLo, f.LocalPortHi = sdf.LocalPort, sdf.LocalPort
		if sdf.LocalPortHigh != 0 {
			f.LocalPortHi = sdf.LocalPortHigh
		}
	}
	far, stopped := effectiveFAR(sess, pdr)
	if stopped || far == nil || actionFromApply(far.ApplyAction) != ActionForward || far.HasRedirect {
		return f, refs
	}
	if far.HasTransportLevelMarking {
		f.QER.DSCPEnabled, f.QER.DSCPValue = true, far.DSCP
	}
	if !downlink {
		f.Action = ActionForward
		return f, refs
	}
	if far.HasOHC && far.OHCDesc == pfcpie.OHCDescGTPUUDPIPv4 {
		f.Action, f.PeerTEID, f.PeerIP = ActionForward, far.OHCTEID, far.OHCIPv4
	}
	return f, refs
}

// betterThan orders PDRs by TS 29.244 §8.2.11 precedence ("lower values
// indicating higher precedence"), PDR ID breaking ties.
func betterThan(a, b *pfcpserver.PDR) bool {
	if a.Precedence != b.Precedence {
		return a.Precedence < b.Precedence
	}
	return a.ID < b.ID
}

// filtersBefore returns the allow-list for a rule compiled from base: the
// candidates that take precedence over it, in evaluation order (TS
// 29.244 §5.2.1: the UP function looks for "the PDR with the highest
// precedence" among those matching; candidates are already sorted).
func filtersBefore(sess *pfcpserver.Session, base *pfcpserver.PDR, candidates []*pfcpserver.PDR, downlink bool) []plannedFilter {
	var out []plannedFilter
	for _, p := range candidates {
		if !betterThan(p, base) {
			break
		}
		f, refs := filterFor(sess, p, downlink)
		out = append(out, plannedFilter{pdrID: p.ID, filter: f, qers: refs})
	}
	return out
}

func sortedPDRs(pdrs []*pfcpserver.PDR) []*pfcpserver.PDR {
	sort.Slice(pdrs, func(i, j int) bool { return betterThan(pdrs[i], pdrs[j]) })
	return pdrs
}

// planSession is the pure compilation step: PFCP session state in, the set
// of BPF operations out. No BPF map I/O, and no counter IDs — each op
// carries its PDR ID and Compiler.sync assigns the counter.
//
// Audit C-4 (allow-lists): PDRs are grouped per BPF map key. Uplink, per
// local TEID: the best-precedence PDR without an SDF Filter is the rule;
// the SDF-filtered PDRs on that TEID that out-rank it become its
// allow-list (they share the TEID through a Traffic Endpoint, TS 29.244
// §5.2.1A.2). Downlink, per UE address: SDF filters that fit the map key
// (protocol + one remote port, a dedicated bearer's TFT) keep their own
// specific entry; every other SDF-filtered PDR becomes an allow-list
// entry of each rule it out-ranks, so the XDP lookup order (specific key,
// then the entry's allow-list, then the entry) still gives the
// highest-precedence matching PDR.
func planSession(sess *pfcpserver.Session, localGTPUIP netip.Addr) sessionPlan {
	var plan sessionPlan
	if sess == nil {
		return plan
	}
	ueIP, ueIPv6 := sessionUEIPs(sess)
	enrichSession := sessionHasHeaderEnrichment(sess)

	ulByTEID := map[uint32][]*pfcpserver.PDR{}
	var dl []*pfcpserver.PDR
	for _, pdr := range sess.PDRs {
		switch {
		case pdr.SourceInterface == pfcpie.InterfaceAccess && pdr.LocalTEID != 0:
			ulByTEID[pdr.LocalTEID] = append(ulByTEID[pdr.LocalTEID], pdr)
		case pdr.SourceInterface == pfcpie.InterfaceCore && (pdr.UEIP.IsValid() || pdr.UEIPv6.IsValid()):
			dl = append(dl, pdr)
		default:
			plan.skipped = append(plan.skipped, pdr.ID)
		}
	}

	for teid, pdrs := range ulByTEID {
		var base *pfcpserver.PDR
		var sdf []*pfcpserver.PDR
		for _, p := range sortedPDRs(pdrs) {
			switch {
			case p.HasSDFFilter:
				sdf = append(sdf, p)
			case base == nil:
				base = p
			default:
				plan.skipped = append(plan.skipped, p.ID) // shadowed by base
			}
		}
		if base == nil {
			for _, p := range sdf {
				plan.skipped = append(plan.skipped, p.ID)
			}
			continue
		}
		plan.ul = append(plan.ul, planUplink(sess, base, teid, ueIP, ueIPv6, filtersBefore(sess, base, sdf, false)))
	}

	dl = sortedPDRs(dl)
	var wildcard []*pfcpserver.PDR
	var keyed, listed []*pfcpserver.PDR
	for _, p := range dl {
		switch {
		case !p.HasSDFFilter:
			wildcard = append(wildcard, p)
		case keyExpressible(p.SDFFilter):
			keyed = append(keyed, p)
		default:
			listed = append(listed, p)
		}
	}
	// One entry per map key: the best-precedence PDR for it.
	seenKey := map[dlKey]bool{}
	for _, p := range append(append([]*pfcpserver.PDR(nil), keyed...), wildcard...) {
		filter := DLFilter{}
		if p.HasSDFFilter {
			// The PDR's SDF Filter (TS 29.244 §8.2.5) projected onto the
			// map key; PFCP stays authoritative (rule C21).
			filter = DLFilter{HasFilter: true, Protocol: p.SDFFilter.Protocol, RemotePort: p.SDFFilter.RemotePort}
		}
		ops := planDownlink(sess, p, filter, localGTPUIP, enrichSession, filtersBefore(sess, p, listed, true))
		kept := false
		for _, op := range ops {
			if seenKey[op.key()] {
				continue
			}
			seenKey[op.key()] = true
			plan.dl = append(plan.dl, op)
			kept = true
		}
		if !kept {
			plan.skipped = append(plan.skipped, p.ID)
		}
	}
	sort.Slice(plan.ul, func(i, j int) bool { return plan.ul[i].pdrID < plan.ul[j].pdrID })
	return plan
}

// planUplink compiles the uplink rule for base (Source Interface Access,
// keyed by its local TEID).
func planUplink(sess *pfcpserver.Session, base *pfcpserver.PDR, teid uint32, ueIP, ueIPv6 netip.Addr, filters []plannedFilter) ulOp {
	qer, qers := qerFor(sess, base)
	action := ActionDrop
	far, stopped := effectiveFAR(sess, base)
	if far != nil && !stopped {
		action = actionFromApply(far.ApplyAction)
		if far.HasTransportLevelMarking {
			qer.DSCPEnabled = true
			qer.DSCPValue = far.DSCP
		}
		switch {
		case action != ActionForward:
		case far.HasRedirect:
			// Audit C-4, TS 29.244 §5.4.7: enforce the redirection in the
			// UP function (internal/upf/redirect answers TCP/80).
			action = ActionDrop
			if redirectable(far) {
				action = ActionRedirect
			}
		case far.HasHeaderEnrichment:
			// Stage F Phase 14: an uplink FAR carrying Header Enrichment
			// content (TS 29.244 §5.2.3/§8.2.67) compiles to ActionEnrich
			// — the XDP program then only diverts this rule's TCP
			// dest-port-80 traffic to the enrichment proxy, everything
			// else forwards normally. Never overrides ActionDrop (rule
			// C21: Apply Action is authoritative).
			action = ActionEnrich
		}
	}
	return ulOp{pdrID: base.ID, teid: teid, ueIP: ueIP, ueIPv6: ueIPv6, action: action, qer: qer, qers: qers, filters: filters}
}

// planDownlink compiles the downlink rule(s) for p (Source Interface
// Core): one per address family it carries.
func planDownlink(sess *pfcpserver.Session, p *pfcpserver.PDR, filter DLFilter, localGTPUIP netip.Addr, enrichSession bool, filters []plannedFilter) []dlOp {
	qer, qers := qerFor(sess, p)
	action := ActionDrop
	var sgwTEID uint32
	var sgwIP netip.Addr
	var innerDSCPEnabled bool
	var innerDSCPValue uint8
	far, stopped := effectiveFAR(sess, p)
	if far != nil && !stopped {
		action = actionFromApply(far.ApplyAction)
		if far.HasOHC && far.OHCDesc == pfcpie.OHCDescGTPUUDPIPv4 {
			sgwTEID = far.OHCTEID
			sgwIP = far.OHCIPv4
		} else if action == ActionForward {
			// FORW with no usable Outer Header Creation: nothing to
			// encapsulate toward. Fail safe rather than emit a GTP-U
			// packet with a zero TEID/IP.
			action = ActionDrop
		}
		if far.HasRedirect {
			// Audit C-4: redirection is of "uplink application traffic"
			// (TS 29.244 §5.4.7); downlink traffic under a redirect FAR
			// (a quota action shared with the downlink PDR) is dropped.
			action = ActionDrop
		}
		if far.HasTransportLevelMarking {
			// Outer (transport) marking per TS 29.244 §8.2.12.
			qer.DSCPEnabled = true
			qer.DSCPValue = far.DSCP
			// Inner (subscriber payload) marking: UPF-local behavior
			// reusing the same operator-resolved DSCP value (no separate
			// wire IE exists for it — see ebpf/xdp_upf_gtpu.c's file
			// header comment).
			innerDSCPEnabled = true
			innerDSCPValue = far.DSCP
		}
	}
	// Stage E Phase 13b: a dual-stack (IPv4v6) PDR carries both UEIP and
	// UEIPv6 on the same PFCP PDR, but the BPF dataplane keeps two
	// independent maps (upf_dl_map/upf_dl6_map), so this compiles to up
	// to two dlOps sharing every other field (one counter per PDR).
	var ops []dlOp
	if p.UEIP.IsValid() {
		// Stage F Phase 14c: the IPv4 downlink rule for an
		// enrichment-enabled session also compiles to ActionEnrich (never
		// overriding an explicit DROP) — the downlink enrichment redirect
		// is IPv4-inner-only, so not applied to the IPv6 dlOp below.
		v4Action := action
		if enrichSession && v4Action == ActionForward {
			v4Action = ActionEnrich
		}
		ops = append(ops, dlOp{
			ueIP: p.UEIP, isV6: false, filter: filter, sgwTEID: sgwTEID, sgwIP: sgwIP, localIP: localGTPUIP,
			pdrID: p.ID, action: v4Action, qer: qer, qers: qers,
			innerDSCPEnabled: innerDSCPEnabled, innerDSCPValue: innerDSCPValue, filters: filters,
		})
	}
	if p.UEIPv6.IsValid() {
		ops = append(ops, dlOp{
			ueIP: p.UEIPv6, isV6: true, filter: filter, sgwTEID: sgwTEID, sgwIP: sgwIP, localIP: localGTPUIP,
			pdrID: p.ID, action: action, qer: qer, qers: qers,
			innerDSCPEnabled: innerDSCPEnabled, innerDSCPValue: innerDSCPValue, filters: filters,
		})
	}
	return ops
}

// errRecorder keeps the first error from a run of map operations, so one
// failing entry doesn't stop the rest of a session being programmed. An
// error attributed to a PDR (recordPDR) is returned as a
// pfcpserver.RuleFailure, so the PFCP rejection can name the rule.
type errRecorder struct {
	first  error
	pdrID  uint16
	hasPDR bool
}

func (e *errRecorder) record(err error) {
	if err != nil && e.first == nil {
		e.first = err
	}
}

func (e *errRecorder) recordPDR(pdrID uint16, err error) {
	if err != nil && e.first == nil {
		e.first, e.pdrID, e.hasPDR = err, pdrID, true
	}
}

func (e *errRecorder) err() error {
	if e.first == nil {
		return nil
	}
	err := fmt.Errorf("bpf: compiler: %w", e.first)
	if e.hasPDR {
		return &pfcpserver.RuleFailure{RuleType: pfcpie.RuleIDTypePDR, RuleID: uint32(e.pdrID), Err: err}
	}
	return err
}

// sync makes the installed BPF state for sess match planSession(sess):
// it assigns counter IDs (keeping each surviving PDR's existing one),
// installs every op, then removes the entries and counters this session
// installed earlier that the new plan no longer contains.
func (c *Compiler) sync(sess *pfcpserver.Session) error {
	plan := planSession(sess, c.localGTPUIP)
	for _, id := range plan.skipped {
		c.log.Warn("bpf: compiler: PDR matches neither known uplink nor downlink shape, skipped", "pdr_id", id)
	}
	if sess == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	seid := sess.UPSEID
	prev := c.sessions[seid]
	if prev == nil {
		prev = &installedSession{counterIDs: map[uint16]uint32{}}
	}

	ids := make(map[uint16]uint32, len(prev.counterIDs))
	counterFor := func(pdrID uint16) uint32 {
		if id, ok := ids[pdrID]; ok {
			return id
		}
		id, ok := prev.counterIDs[pdrID]
		if !ok {
			id = c.counters.alloc()
		}
		ids[pdrID] = id
		return id
	}

	var errs errRecorder
	// Audit M-3/M-15: one shared bucket per (QER, direction), kept across
	// syncs; rewritten only when its MBR changes, so a session update
	// does not refill every bucket.
	qerSlots := map[qerKey]installedQER{}
	slotsFor := func(ownerPDR uint16, refs []qerRef) (slots [MaxQERsPerRule]uint32) {
		if len(refs) > MaxQERsPerRule {
			errs.recordPDR(ownerPDR, fmt.Errorf("%d QERs with an MBR, at most %d supported", len(refs), MaxQERsPerRule))
			refs = refs[:MaxQERsPerRule]
		}
		for i, r := range refs {
			q, ok := qerSlots[r.key]
			if !ok {
				old, had := prev.qerSlots[r.key]
				q = installedQER{slot: old.slot, mbrKbps: r.mbrKbps}
				if !had {
					q.slot = c.qerSlots.alloc()
				}
				if !had || old.mbrKbps != r.mbrKbps {
					errs.recordPDR(ownerPDR, c.dp.InstallQER(q.slot, q.mbrKbps))
				}
				qerSlots[r.key] = q
			}
			slots[i] = q.slot
		}
		return slots
	}
	filterSets := map[uint32]uint32{}
	// installFilters writes a rule's allow-list into its set (the rule's
	// own counter ID) before the rule itself points at it (audit C-4).
	installFilters := func(ownerPDR uint16, set uint32, filters []plannedFilter) FilterSetRef {
		if len(filters) > MaxFilters {
			errs.recordPDR(ownerPDR, fmt.Errorf("%d allow-list filters, at most %d supported", len(filters), MaxFilters))
			filters = filters[:MaxFilters]
		}
		for idx := range filters {
			pf := &filters[idx]
			pf.filter.CounterID = counterFor(pf.pdrID)
			pf.filter.QER.Slots = slotsFor(pf.pdrID, pf.qers)
			errs.recordPDR(pf.pdrID, c.dp.InitStats(pf.filter.CounterID))
			errs.recordPDR(pf.pdrID, c.dp.InstallFilter(set, uint32(idx), pf.filter))
		}
		n := uint32(len(filters))
		if n > 0 {
			filterSets[set] = n
		}
		return FilterSetRef{ID: set, N: n}
	}
	newUL := make(map[uint32]struct{}, len(plan.ul))
	for i := range plan.ul {
		op := &plan.ul[i]
		op.counterID = counterFor(op.pdrID)
		op.qer.Slots = slotsFor(op.pdrID, op.qers)
		errs.recordPDR(op.pdrID, c.dp.InitStats(op.counterID))
		fs := installFilters(op.pdrID, op.counterID, op.filters)
		errs.recordPDR(op.pdrID, c.dp.InstallULRule(op.teid, op.ueIP, op.ueIPv6, op.action, op.counterID, op.qer, fs))
		c.ulOwner[op.teid] = seid
		newUL[op.teid] = struct{}{}
	}
	newDL := make(map[dlKey]struct{}, len(plan.dl))
	for i := range plan.dl {
		// op.filter is the zero DLFilter{} (wildcard) for a PDR with no
		// SDF Filter — the default bearer's downlink PDR — and a specific
		// (protocol, remote_port) filter for a dedicated bearer's
		// (docs/compliance/phase8b-downlink-sdf-classification.md).
		// op.isV6 selects the IPv4 or IPv6 downlink map (Stage E Phase
		// 13b).
		op := &plan.dl[i]
		op.counterID = counterFor(op.pdrID)
		op.qer.Slots = slotsFor(op.pdrID, op.qers)
		errs.recordPDR(op.pdrID, c.dp.InitStats(op.counterID))
		fs := installFilters(op.pdrID, op.counterID, op.filters)
		if op.isV6 {
			errs.recordPDR(op.pdrID, c.dp.InstallDL6Rule(op.ueIP, op.filter, op.sgwTEID, op.sgwIP, op.localIP, op.action, op.counterID, op.qer, op.innerDSCPEnabled, op.innerDSCPValue, fs))
		} else {
			errs.recordPDR(op.pdrID, c.dp.InstallDLRule(op.ueIP, op.filter, op.sgwTEID, op.sgwIP, op.localIP, op.action, op.counterID, op.qer, op.innerDSCPEnabled, op.innerDSCPValue, fs))
		}
		c.dlOwner[op.key()] = seid
		newDL[op.key()] = struct{}{}
	}

	var staleUL []ulOp
	for _, op := range prev.plan.ul {
		if _, ok := newUL[op.teid]; !ok {
			staleUL = append(staleUL, op)
		}
	}
	var staleDL []dlOp
	for _, op := range prev.plan.dl {
		if _, ok := newDL[op.key()]; !ok {
			staleDL = append(staleDL, op)
		}
	}
	c.removeOps(seid, staleUL, staleDL, &errs)
	// Allow-list entries a set no longer has (audit C-4). Removed after
	// the rules stopped pointing at them.
	for set, n := range prev.filterSets {
		c.removeFilters(set, filterSets[set], n, &errs)
	}
	for pdrID, id := range prev.counterIDs {
		if _, ok := ids[pdrID]; !ok {
			errs.record(c.dp.RemoveStats(id))
			c.counters.release(id)
		}
	}
	// Buckets no rule uses any more, after the rules stopped naming them.
	for k, q := range prev.qerSlots {
		if _, ok := qerSlots[k]; !ok {
			errs.record(c.dp.RemoveQER(q.slot))
			c.qerSlots.release(q.slot)
		}
	}

	c.sessions[seid] = &installedSession{counterIDs: ids, plan: plan, filterSets: filterSets, qerSlots: qerSlots}
	return errs.err()
}

// removeFilters deletes entries from..to-1 of allow-list set. Must be
// called with c.mu held.
func (c *Compiler) removeFilters(set, from, to uint32, errs *errRecorder) {
	for idx := from; idx < to; idx++ {
		errs.record(c.dp.RemoveFilter(set, idx))
	}
}

// removeOps deletes the given UL/DL entries — only those still owned by
// seid (see Compiler's doc comment). Must be called with c.mu held.
func (c *Compiler) removeOps(seid uint64, ul []ulOp, dl []dlOp, errs *errRecorder) {
	for _, op := range ul {
		if c.ulOwner[op.teid] != seid {
			continue
		}
		delete(c.ulOwner, op.teid)
		errs.record(c.dp.RemoveULRule(op.teid))
	}
	for _, op := range dl {
		k := op.key()
		if c.dlOwner[k] != seid {
			continue
		}
		delete(c.dlOwner, k)
		if op.isV6 {
			errs.record(c.dp.RemoveDL6Rule(op.ueIP, op.filter))
		} else {
			errs.record(c.dp.RemoveDLRule(op.ueIP, op.filter))
		}
	}
}
