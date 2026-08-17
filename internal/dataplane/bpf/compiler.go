package bpf

import (
	"fmt"
	"hash/fnv"
	"log/slog"
	"net/netip"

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
type Compiler struct {
	dp          *XDPDataplane
	localGTPUIP netip.Addr // this UPF's own S5/S8-U GTP-U address, used as the downlink outer src IP
	log         *slog.Logger
}

// NewCompiler creates a rule compiler for dp. localGTPUIP is this UPF's own
// S5/S8-U GTP-U address (the same address advertised as Node ID / F-TEID
// over PFCP — see internal/upf/pfcpserver.New's nodeIP).
func NewCompiler(dp *XDPDataplane, localGTPUIP netip.Addr, log *slog.Logger) *Compiler {
	return &Compiler{dp: dp, localGTPUIP: localGTPUIP, log: log}
}

func (c *Compiler) InstallSession(sess *pfcpserver.Session) error {
	return c.apply(planSession(sess, c.localGTPUIP))
}

func (c *Compiler) UpdateSession(sess *pfcpserver.Session) error {
	return c.apply(planSession(sess, c.localGTPUIP))
}

func (c *Compiler) RemoveSession(sess *pfcpserver.Session) error {
	plan := planSession(sess, c.localGTPUIP)
	plan.remove = true
	return c.apply(plan)
}

// ulOp and dlOp are the pure, dp-independent result of compiling one PDR —
// exactly what would be installed or removed, with no BPF map I/O. Kept
// separate from Compiler.apply so the compilation logic (direction
// classification, PFCP Apply Action -> BPF action, counter ID derivation,
// the uplink-anti-spoof-IP cross-PDR lookup) is unit-testable without a
// loaded XDPDataplane.
type ulOp struct {
	teid      uint32
	ueIP      netip.Addr
	action    uint8
	counterID uint32
}

type dlOp struct {
	ueIP      netip.Addr
	sgwTEID   uint32
	sgwIP     netip.Addr
	localIP   netip.Addr
	action    uint8
	counterID uint32
}

type sessionPlan struct {
	remove bool
	ul     []ulOp
	dl     []dlOp
	// skipped records PDRs that matched neither the known uplink nor
	// downlink shape, for logging by the caller (kept out of this pure
	// function's signature otherwise).
	skipped []uint16
}

// sessionUEIP finds the UE IP bound to this session — present on the
// downlink PDR's UE IP Address match, per the Phase 3 provisioner's PDR 2.
// Used to populate the uplink rule's anti-spoofing check, since the
// uplink PDR itself (PDR 1, Source Interface=Access) carries no UE IP in
// its own PFCP representation — this reads information already present in
// the authoritative session state (a different PDR in the same session),
// it does not add a new PFCP-level concept (see
// docs/compliance/phase4-xdp-ebpf-dataplane.md).
func sessionUEIP(sess *pfcpserver.Session) netip.Addr {
	for _, pdr := range sess.PDRs {
		if pdr.UEIP.IsValid() {
			return pdr.UEIP
		}
	}
	return netip.Addr{}
}

// ruleCounterID derives a stable, globally-unique-enough counter ID for a
// (session, PDR) pair without needing a separate allocator: PDR IDs (1, 2)
// are only unique within a session, so install and remove must both be
// able to independently recompute the same ID for the same PDR.
func ruleCounterID(upSEID uint64, pdrID uint16) uint32 {
	h := fnv.New32a()
	var b [10]byte
	b[0] = byte(upSEID >> 56)
	b[1] = byte(upSEID >> 48)
	b[2] = byte(upSEID >> 40)
	b[3] = byte(upSEID >> 32)
	b[4] = byte(upSEID >> 24)
	b[5] = byte(upSEID >> 16)
	b[6] = byte(upSEID >> 8)
	b[7] = byte(upSEID)
	b[8] = byte(pdrID >> 8)
	b[9] = byte(pdrID)
	h.Write(b[:])
	return h.Sum32()
}

func actionFromApply(applyAction uint8) uint8 {
	if applyAction&pfcpie.ApplyActionFORW != 0 {
		return ActionForward
	}
	return ActionDrop // DROP, or unrecognized/unset — fail safe, never silently forward
}

// planSession is the pure compilation step: PFCP session state in, the set
// of BPF operations out. No BPF map I/O.
func planSession(sess *pfcpserver.Session, localGTPUIP netip.Addr) sessionPlan {
	var plan sessionPlan
	if sess == nil {
		return plan
	}
	ueIP := sessionUEIP(sess)

	for _, pdr := range sess.PDRs {
		far := sess.FARs[pdr.FARID]
		counterID := ruleCounterID(sess.UPSEID, pdr.ID)

		switch {
		case pdr.SourceInterface == pfcpie.InterfaceAccess && pdr.LocalTEID != 0:
			action := ActionDrop
			if far != nil {
				action = actionFromApply(far.ApplyAction)
			}
			plan.ul = append(plan.ul, ulOp{teid: pdr.LocalTEID, ueIP: ueIP, action: action, counterID: counterID})

		case pdr.SourceInterface == pfcpie.InterfaceCore && pdr.UEIP.IsValid():
			action := ActionDrop
			var sgwTEID uint32
			var sgwIP netip.Addr
			if far != nil {
				action = actionFromApply(far.ApplyAction)
				if far.HasOHC && far.OHCDesc == pfcpie.OHCDescGTPUUDPIPv4 {
					sgwTEID = far.OHCTEID
					sgwIP = far.OHCIPv4
				} else if action == ActionForward {
					// FORW with no usable Outer Header Creation: nothing to
					// encapsulate toward. Fail safe rather than emit a
					// GTP-U packet with a zero TEID/IP.
					action = ActionDrop
				}
			}
			plan.dl = append(plan.dl, dlOp{
				ueIP: pdr.UEIP, sgwTEID: sgwTEID, sgwIP: sgwIP, localIP: localGTPUIP,
				action: action, counterID: counterID,
			})

		default:
			plan.skipped = append(plan.skipped, pdr.ID)
		}
	}
	return plan
}

func (c *Compiler) apply(plan sessionPlan) error {
	for _, id := range plan.skipped {
		c.log.Warn("bpf: compiler: PDR matches neither known uplink nor downlink shape, skipped", "pdr_id", id)
	}
	var firstErr error
	record := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}

	for _, op := range plan.ul {
		if plan.remove {
			record(c.dp.RemoveULRule(op.teid))
			record(c.dp.RemoveStats(op.counterID))
			continue
		}
		record(c.dp.InitStats(op.counterID))
		record(c.dp.InstallULRule(op.teid, op.ueIP, op.action, op.counterID))
	}
	for _, op := range plan.dl {
		if plan.remove {
			record(c.dp.RemoveDLRule(op.ueIP))
			record(c.dp.RemoveStats(op.counterID))
			continue
		}
		record(c.dp.InitStats(op.counterID))
		record(c.dp.InstallDLRule(op.ueIP, op.sgwTEID, op.sgwIP, op.localIP, op.action, op.counterID))
	}
	if firstErr != nil {
		return fmt.Errorf("bpf: compiler: %w", firstErr)
	}
	return nil
}
