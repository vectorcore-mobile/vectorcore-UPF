// Package bpf provides the XDP GTP-U fast-path dataplane for the UPF.
// The BPF program (ebpf/xdp_upf_gtpu.c) attaches to the S5/S8-U and SGi
// interfaces and performs real GTP-U decapsulation (uplink) / encapsulation
// (downlink), routed via the kernel FIB rather than a reimplemented routing
// table (per the Stage A Phase 1 handoff's explicit preference).
package bpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"structs"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

var removeMemlockOnce sync.Once

// ensureMemlockRemoved raises RLIMIT_MEMLOCK if the kernel still enforces
// it for BPF map creation (pre-5.11-style accounting, or a container/cgroup
// configuration that re-imposes it) — without this, BPF map creation fails
// with "operation not permitted" even when running as root with CAP_BPF.
// Safe to call more than once; only the first call does anything.
func ensureMemlockRemoved() {
	removeMemlockOnce.Do(func() {
		_ = rlimit.RemoveMemlock()
	})
}

const (
	ActionForward uint8 = 1
	ActionDrop    uint8 = 2
	// ActionEnrich (Stage F Phase 14) matches ebpf/xdp_upf_gtpu.c's
	// ACTION_ENRICH — only TCP dest-port-80 traffic on this uplink rule is
	// redirected to the header-enrichment proxy; everything else on the
	// same rule forwards exactly like ActionForward.
	ActionEnrich uint8 = 3
	// ActionRedirect (audit C-4) matches ACTION_REDIRECT: an uplink rule
	// whose FAR carries Redirect Information (TS 29.244 §5.4.7). Its
	// TCP/80 traffic goes to upf_redirect_rb for internal/upf/redirect;
	// the rest is dropped.
	ActionRedirect uint8 = 4
)

// XDPDataplane manages the XDP GTP-U program and its BPF maps. It attaches
// to the S5/S8-U ingress interface and every configured SGi ingress
// interface (per-APN, e.g. distinct VLAN sub-interfaces — see
// docs/compliance/phase4-xdp-ebpf-dataplane.md's Phase 4 fix-up addendum),
// deduped by resolved Linux ifindex so a name that turns out to share the
// S5/S8-U interface's ifindex (or another SGi entry's) is never attached
// twice.
type XDPDataplane struct {
	objs        XdpUpfGtpuObjects
	s5uLink     link.Link
	sgiLinks    []link.Link
	s5uIfindex  uint32
	sgiIfindex  []uint32 // unique ifindexes actually attached for SGi (excludes any equal to s5uIfindex)
	sharedIface bool     // true if at least one configured SGi ifname resolved to the S5/S8-U ifindex
}

// New loads the XDP GTP-U program in xdp-generic mode (the mode that
// reliably works in VM/sandboxed environments — see loader_test.go and
// docs/compliance/phase4-xdp-ebpf-dataplane.md).
func New(s5uIfname string, sgiIfnames []string, maxEntries int) (*XDPDataplane, error) {
	return NewWithMode(s5uIfname, sgiIfnames, maxEntries, "xdp-generic")
}

// sgiTarget is one configured SGi interface, resolved to its Linux ifindex.
type sgiTarget struct {
	name    string
	ifindex uint32
}

// dedupSGiTargets returns the unique targets among targets by ifindex,
// excluding s5uIfindex, preserving first-seen order (the surviving entry
// for a repeated ifindex keeps the first name seen — used only for
// diagnostics, since attach itself operates on the ifindex). Pure function
// — no kernel/BPF dependency — so it is unit-testable even where real BPF
// attach is not (see loader_test.go and the sandbox limitation documented
// in docs/compliance/phase4-xdp-ebpf-dataplane.md).
func dedupSGiTargets(s5uIfindex uint32, targets []sgiTarget) []sgiTarget {
	seen := map[uint32]struct{}{s5uIfindex: {}}
	var out []sgiTarget
	for _, t := range targets {
		if _, ok := seen[t.ifindex]; ok {
			continue
		}
		seen[t.ifindex] = struct{}{}
		out = append(out, t)
	}
	return out
}

// NewWithMode loads the XDP GTP-U program and attaches it to the S5/S8-U
// interface and every configured SGi interface's ingress hook. driverMode
// must be xdp-generic, xdp-native, or xdp-offload.
func NewWithMode(s5uIfname string, sgiIfnames []string, maxEntries int, driverMode string) (*XDPDataplane, error) {
	ensureMemlockRemoved()

	if len(sgiIfnames) == 0 {
		return nil, fmt.Errorf("bpf: at least one SGi interface must be configured")
	}

	s5uIface, err := net.InterfaceByName(s5uIfname)
	if err != nil {
		return nil, fmt.Errorf("bpf: S5/S8-U interface %q not found: %w", s5uIfname, err)
	}
	s5uIfindex := uint32(s5uIface.Index)

	targets := make([]sgiTarget, 0, len(sgiIfnames))
	sharedIface := false
	for _, name := range sgiIfnames {
		iface, err := net.InterfaceByName(name)
		if err != nil {
			return nil, fmt.Errorf("bpf: SGi interface %q not found: %w", name, err)
		}
		idx := uint32(iface.Index)
		if idx == s5uIfindex {
			sharedIface = true
		}
		targets = append(targets, sgiTarget{name: name, ifindex: idx})
	}
	attachTargets := dedupSGiTargets(s5uIfindex, targets)
	attachIfindexes := make([]uint32, len(attachTargets))
	for i, t := range attachTargets {
		attachIfindexes[i] = t.ifindex
	}

	spec, err := LoadXdpUpfGtpu()
	if err != nil {
		return nil, fmt.Errorf("bpf: load BPF spec: %w", err)
	}
	if maxEntries > 0 {
		for _, name := range []string{"upf_ul_map", "upf_dl_map", "upf_dl6_map", "upf_rule_stats", "upf_qer_map"} {
			if m, ok := spec.Maps[name]; ok {
				m.MaxEntries = uint32(maxEntries)
			}
		}
	}

	flags, err := xdpAttachFlags(driverMode)
	if err != nil {
		return nil, err
	}

	d := &XDPDataplane{
		s5uIfindex:  s5uIfindex,
		sgiIfindex:  attachIfindexes,
		sharedIface: sharedIface,
	}

	if err := spec.LoadAndAssign(&d.objs, nil); err != nil {
		return nil, fmt.Errorf("bpf: load BPF objects: %w", err)
	}

	d.s5uLink, err = link.AttachXDP(link.XDPOptions{
		Interface: int(s5uIfindex),
		Program:   d.objs.XdpUpfGtpuFunc,
		Flags:     flags,
	})
	if err != nil {
		d.objs.Close()
		return nil, fmt.Errorf("bpf: attach XDP to S5/S8-U interface %q mode %s: %w", s5uIfname, driverMode, err)
	}

	for _, t := range attachTargets {
		l, err := link.AttachXDP(link.XDPOptions{
			Interface: int(t.ifindex),
			Program:   d.objs.XdpUpfGtpuFunc,
			Flags:     flags,
		})
		if err != nil {
			d.Close()
			return nil, fmt.Errorf("bpf: attach XDP to SGi interface %q (ifindex %d) mode %s: %w", t.name, t.ifindex, driverMode, err)
		}
		d.sgiLinks = append(d.sgiLinks, l)
	}

	return d, nil
}

func xdpAttachFlags(driverMode string) (link.XDPAttachFlags, error) {
	switch driverMode {
	case "", "xdp-generic", "generic":
		return link.XDPGenericMode, nil
	case "xdp-native", "native":
		return link.XDPDriverMode, nil
	case "xdp-offload":
		return link.XDPOffloadMode, nil
	default:
		return 0, fmt.Errorf("bpf: unsupported XDP driver mode %q", driverMode)
	}
}

// S5UIfindex returns the kernel interface index of the S5/S8-U interface.
func (d *XDPDataplane) S5UIfindex() uint32 { return d.s5uIfindex }

// SGiIfindexes returns the unique kernel interface indexes actually
// attached for SGi (excludes any that equal S5UIfindex — see
// SharedInterface).
func (d *XDPDataplane) SGiIfindexes() []uint32 { return d.sgiIfindex }

// SharedInterface reports whether at least one configured SGi interface
// resolved to the same Linux ifindex as S5/S8-U (single-NIC deployment for
// that Network Instance — no separate attach was made for it).
func (d *XDPDataplane) SharedInterface() bool { return d.sharedIface }

// ConfigureConfig writes the singleton XDP config map (unknown-TEID
// disposition, DSCP outer marking).
func (d *XDPDataplane) ConfigureConfig(unknownTEIDDrop bool, dscpEnabled bool, dscpValue uint8) error {
	if dscpValue > 63 {
		return fmt.Errorf("bpf: DSCP must be in range 0-63, got %d", dscpValue)
	}
	val := XdpUpfGtpuUpfConfig{
		UnknownTeidDrop: boolToU8(unknownTEIDDrop),
		DscpEnabled:     boolToU8(dscpEnabled),
		DscpValue:       dscpValue,
	}
	var key uint32
	if err := d.objs.UpfConfigMap.Update(key, val, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("bpf: upf_config_map update: %w", err)
	}
	return nil
}

// Program returns the loaded, already-attached xdp_upf_gtpu_func program
// handle (header-enrichment transport redesign — see
// docs/compliance/header-enrichment-ringbuf-live-frames.md). Used by
// internal/upf/enrichrunner to re-run the real decap/FIB/QER/DSCP logic
// on a proxy-modified uplink frame via
// BPF_PROG_RUN(BPF_F_TEST_XDP_LIVE_FRAMES), rather than writing it to any
// device.
func (d *XDPDataplane) Program() *ebpf.Program { return d.objs.XdpUpfGtpuFunc }

// ReinjectTXProgram returns the loaded xdp_reinject_tx program handle —
// a trivial, always-XDP_TX program (never attached to any real
// interface) internal/upf/enrichrunner runs via
// BPF_PROG_RUN(BPF_F_TEST_XDP_LIVE_FRAMES) to transmit an ACK-adjusted
// downlink frame that handle_downlink already fully processed on its
// first pass — see that program's doc comment in ebpf/xdp_upf_gtpu.c.
func (d *XDPDataplane) ReinjectTXProgram() *ebpf.Program { return d.objs.XdpReinjectTx }

// EnrichUplinkRingbuf returns the upf_enrich_ul_rb map — still-GTP-U-
// encapsulated uplink frames ACTION_ENRICH diverted before decapsulation.
func (d *XDPDataplane) EnrichUplinkRingbuf() *ebpf.Map { return d.objs.UpfEnrichUlRb }

// EnrichDownlinkRingbuf returns the upf_enrich_dl_rb map — fully
// processed downlink frames ACTION_ENRICH diverted after encapsulation.
func (d *XDPDataplane) EnrichDownlinkRingbuf() *ebpf.Map { return d.objs.UpfEnrichDlRb }

// NeighRequestRingbuf returns the ring buffer the XDP program reports
// unresolved next hops on (audit M-10; record layout XdpUpfGtpuUpfNeighReq,
// decoded by internal/upf/neigh).
func (d *XDPDataplane) NeighRequestRingbuf() *ebpf.Map { return d.objs.UpfNeighRb }

// UnknownTEIDRingbuf is the upf_teid_rb ring buffer: with unknown_teid_drop
// set, the XDP program reports each dropped unknown-TEID G-PDU here so
// internal/upf/gtpu can return an Error Indication (audit C-5, TS 29.281
// §7.3.1).
func (d *XDPDataplane) UnknownTEIDRingbuf() *ebpf.Map { return d.objs.UpfTeidRb }

// RedirectRingbuf returns upf_redirect_rb (audit C-4): uplink HTTP frames
// of ACTION_REDIRECT rules, for internal/upf/redirect.
func (d *XDPDataplane) RedirectRingbuf() *ebpf.Map { return d.objs.UpfRedirectRb }

func boolToU8(v bool) uint8 {
	if v {
		return 1
	}
	return 0
}

// QER is the per-rule QoS Enforcement state a Compiler compiles into a BPF
// map entry (Stage B Phase 7): Gate Status comes from PFCP QER state (TS
// 29.244 §8.2.7); DSCPEnabled/DSCPValue is this project's locally-resolved
// QCI-driven marking (internal/smf/policy) — see ebpf/xdp_upf_gtpu.c's
// file header comment for why there is no wire IE for the latter. Slots
// (audit M-3/M-15) name the shared upf_qer_map buckets holding the MBRs
// (§8.2.8) of the PDR's QERs; 0 = none.
type QER struct {
	GateOpen    bool
	DSCPEnabled bool
	DSCPValue   uint8
	Slots       [MaxQERsPerRule]uint32
}

// MaxQERsPerRule is how many MBR-carrying QERs one PDR can reference in
// the dataplane — the XDP program's UPF_MAX_QERS.
const MaxQERsPerRule = 2

// bpfQER is the generated (anonymous) struct upf_qer_state type.
type bpfQER = struct {
	_           structs.HostLayout
	GateOpen    uint8
	DscpEnabled uint8
	DscpValue   uint8
	Pad         uint8
	QerSlot     [2]uint32
}

func qerValue(q QER) bpfQER {
	return bpfQER{GateOpen: boolToU8(q.GateOpen), DscpEnabled: boolToU8(q.DSCPEnabled), DscpValue: q.DSCPValue, QerSlot: q.Slots}
}

// InstallQER writes shared QER bucket slot with an MBR of mbrKbps (0 =
// unlimited), resetting its token bucket (audit M-3/M-15).
func (d *XDPDataplane) InstallQER(slot, mbrKbps uint32) error {
	if err := d.objs.UpfQerMap.Put(slot, XdpUpfGtpuUpfQerBucket{MbrKbps: mbrKbps}); err != nil {
		return fmt.Errorf("bpf: upf_qer_map put slot=%d: %w", slot, err)
	}
	return nil
}

// RemoveQER deletes shared QER bucket slot. Returns nil if not present.
func (d *XDPDataplane) RemoveQER(slot uint32) error {
	err := d.objs.UpfQerMap.Delete(slot)
	if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("bpf: upf_qer_map delete slot=%d: %w", slot, err)
	}
	return nil
}

// InstallULRule inserts or updates one uplink forwarding rule, keyed by
// the UPF-allocated local uplink TEID. ueIPv4/ueIPv6 (Stage E Phase 13b)
// are this bearer's anti-spoof addresses — either may be the invalid/zero
// netip.Addr if the session has no address of that family; a dual-stack
// bearer passes both, since one TEID can carry either family's inner
// traffic (see planSession/sessionUEIPs).
func (d *XDPDataplane) InstallULRule(teid uint32, ueIPv4, ueIPv6 netip.Addr, action uint8, counterID uint32, qer QER, filters FilterSetRef) error {
	key := XdpUpfGtpuUpfUlKey{Teid: teid}
	val := XdpUpfGtpuUpfUlValue{Action: action, CounterId: counterID, FilterSet: filters.ID, N_filters: filters.N}
	if ueIPv4.IsValid() {
		val.HasIp4 = 1
		val.UeIp = ipToU32(ueIPv4)
	}
	if ueIPv6.IsValid() {
		val.HasIp6 = 1
		val.UeIp6 = ip6ToBytes(ueIPv6)
	}
	val.Qer = qerValue(qer)
	if err := d.objs.UpfUlMap.Put(key, val); err != nil {
		return fmt.Errorf("bpf: upf_ul_map put teid=%#x: %w", teid, err)
	}
	return nil
}

// RemoveULRule deletes an uplink rule. Returns nil if not present.
func (d *XDPDataplane) RemoveULRule(teid uint32) error {
	err := d.objs.UpfUlMap.Delete(XdpUpfGtpuUpfUlKey{Teid: teid})
	if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("bpf: upf_ul_map delete teid=%#x: %w", teid, err)
	}
	return nil
}

// DLFilter is the (protocol, remote port) TFT-derived discriminator that
// lets more than one downlink rule exist for the same UE IP (Stage B
// Phase 8 — dedicated bearers). The zero value is the default bearer's
// wildcard entry — see ebpf/xdp_upf_gtpu.c's struct upf_dl_key comment.
type DLFilter struct {
	HasFilter  bool
	Protocol   uint8
	RemotePort uint16
}

// InstallDLRule inserts or updates one downlink forwarding rule, keyed by
// the UE's IPv4 address plus filter (Stage B Phase 8 — the zero DLFilter
// is the default bearer's wildcard entry; a dedicated bearer's entry
// carries its TFT's protocol/remote-port). qer governs Gate/MBR policing
// and outer (transport-level) marking; innerDSCPEnabled/innerDSCPValue
// governs the separate inner (subscriber payload) marking — see
// ebpf/xdp_upf_gtpu.c's file header comment for why downlink has two
// independent marking points and uplink has only one
// (QER.DSCPEnabled/DSCPValue).
func (d *XDPDataplane) InstallDLRule(ueIP netip.Addr, filter DLFilter, sgwTEID uint32, sgwIP, localIP netip.Addr, action uint8, counterID uint32, qer QER, innerDSCPEnabled bool, innerDSCPValue uint8, filters FilterSetRef) error {
	key := XdpUpfGtpuUpfDlKey{UeIp: ipToU32(ueIP)}
	if filter.HasFilter {
		key.Protocol = filter.Protocol
		key.RemotePort = hostU16ToBE(filter.RemotePort)
	}
	val := XdpUpfGtpuUpfDlValue{
		Action:    action,
		SgwTeidBe: hostU32ToBE(sgwTEID),
		SgwIp:     ipToU32(sgwIP),
		LocalIp:   ipToU32(localIP),
		CounterId: counterID,
		FilterSet: filters.ID,
		N_filters: filters.N,
	}
	val.Qer = qerValue(qer)
	val.InnerDscpEnabled = boolToU8(innerDSCPEnabled)
	val.InnerDscpValue = innerDSCPValue
	if err := d.objs.UpfDlMap.Put(key, val); err != nil {
		return fmt.Errorf("bpf: upf_dl_map put ue_ip=%s: %w", ueIP, err)
	}
	return nil
}

// RemoveDLRule deletes a downlink rule matching ueIP+filter. Returns nil
// if not present.
func (d *XDPDataplane) RemoveDLRule(ueIP netip.Addr, filter DLFilter) error {
	key := XdpUpfGtpuUpfDlKey{UeIp: ipToU32(ueIP)}
	if filter.HasFilter {
		key.Protocol = filter.Protocol
		key.RemotePort = hostU16ToBE(filter.RemotePort)
	}
	err := d.objs.UpfDlMap.Delete(key)
	if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("bpf: upf_dl_map delete ue_ip=%s: %w", ueIP, err)
	}
	return nil
}

// InstallDL6Rule is InstallDLRule's IPv6 analogue (Stage E Phase 13b),
// keyed into the separate upf_dl6_map — see ebpf/xdp_upf_gtpu.c's
// struct upf_dl6_key comment for why this is a second map rather than a
// variable-length key in upf_dl_map. Every parameter beyond ueIP has the
// exact same meaning as InstallDLRule's (the outer GTP-U transport this
// project's dataplane builds is always IPv4 regardless of the inner UE
// address family — see that file's header comment).
func (d *XDPDataplane) InstallDL6Rule(ueIP netip.Addr, filter DLFilter, sgwTEID uint32, sgwIP, localIP netip.Addr, action uint8, counterID uint32, qer QER, innerDSCPEnabled bool, innerDSCPValue uint8, filters FilterSetRef) error {
	key := XdpUpfGtpuUpfDl6Key{UeIp6: ip6ToBytes(ueIP)}
	if filter.HasFilter {
		key.Protocol = filter.Protocol
		key.RemotePort = hostU16ToBE(filter.RemotePort)
	}
	val := XdpUpfGtpuUpfDlValue{
		Action:    action,
		SgwTeidBe: hostU32ToBE(sgwTEID),
		SgwIp:     ipToU32(sgwIP),
		LocalIp:   ipToU32(localIP),
		CounterId: counterID,
		FilterSet: filters.ID,
		N_filters: filters.N,
	}
	val.Qer = qerValue(qer)
	val.InnerDscpEnabled = boolToU8(innerDSCPEnabled)
	val.InnerDscpValue = innerDSCPValue
	if err := d.objs.UpfDl6Map.Put(key, val); err != nil {
		return fmt.Errorf("bpf: upf_dl6_map put ue_ip=%s: %w", ueIP, err)
	}
	return nil
}

// RemoveDL6Rule deletes an IPv6 downlink rule matching ueIP+filter.
// Returns nil if not present.
func (d *XDPDataplane) RemoveDL6Rule(ueIP netip.Addr, filter DLFilter) error {
	key := XdpUpfGtpuUpfDl6Key{UeIp6: ip6ToBytes(ueIP)}
	if filter.HasFilter {
		key.Protocol = filter.Protocol
		key.RemotePort = hostU16ToBE(filter.RemotePort)
	}
	err := d.objs.UpfDl6Map.Delete(key)
	if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("bpf: upf_dl6_map delete ue_ip=%s: %w", ueIP, err)
	}
	return nil
}

// FilterSetRef points a UL/DL rule at its allow-list (audit C-4): entries
// 0..N-1 of filter set ID in upf_filter_map. N 0 means no allow-list.
type FilterSetRef struct {
	ID, N uint32
}

// Filter is one allow-list entry (audit C-4) — see ebpf/xdp_upf_gtpu.c's
// struct upf_filter. An invalid Remote matches any address; a port range
// of 0-65535 matches any port. PeerTEID/PeerIP are the downlink GTP-U
// target and are unused on uplink.
type Filter struct {
	Remote                     netip.Prefix
	Protocol                   uint8
	RemotePortLo, RemotePortHi uint16
	LocalPortLo, LocalPortHi   uint16
	Action                     uint8
	CounterID                  uint32
	PeerTEID                   uint32
	PeerIP                     netip.Addr
	// QER is the filter PDR's own QoS (audit M-15).
	QER QER
}

// MaxFilters is the most allow-list entries one rule can have — the XDP
// program's UPF_MAX_FILTERS.
const MaxFilters = 32

// filterValue converts f to the BPF map value.
func filterValue(f Filter) XdpUpfGtpuUpfFilter {
	v := XdpUpfGtpuUpfFilter{
		Proto: f.Protocol, Action: f.Action,
		RportLo: f.RemotePortLo, RportHi: f.RemotePortHi,
		LportLo: f.LocalPortLo, LportHi: f.LocalPortHi,
		CounterId: f.CounterID, TeidBe: hostU32ToBE(f.PeerTEID), PeerIp: ipToU32(f.PeerIP),
		Qer: qerValue(f.QER),
	}
	if f.Remote.IsValid() {
		a := f.Remote.Addr()
		if a.Is4() {
			v.Family = afInet
			b := a.As4()
			copy(v.Raddr[:], b[:])
		} else {
			v.Family = afInet6
			v.Raddr = a.As16()
		}
		v.PrefixLen = uint8(f.Remote.Bits())
	}
	return v
}

// afInet/afInet6 are the XDP program's UPF_AF_INET/UPF_AF_INET6.
const (
	afInet  = 2
	afInet6 = 10
)

// InstallFilter writes entry idx of filter set setID (audit C-4).
func (d *XDPDataplane) InstallFilter(setID, idx uint32, f Filter) error {
	if err := d.objs.UpfFilterMap.Put(XdpUpfGtpuUpfFilterKey{SetId: setID, Idx: idx}, filterValue(f)); err != nil {
		return fmt.Errorf("bpf: upf_filter_map put set=%d idx=%d: %w", setID, idx, err)
	}
	return nil
}

// RemoveFilter deletes entry idx of filter set setID. Returns nil if not
// present.
func (d *XDPDataplane) RemoveFilter(setID, idx uint32) error {
	err := d.objs.UpfFilterMap.Delete(XdpUpfGtpuUpfFilterKey{SetId: setID, Idx: idx})
	if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("bpf: upf_filter_map delete set=%d idx=%d: %w", setID, idx, err)
	}
	return nil
}

// InitStats creates a zeroed per-CPU entry in upf_rule_stats for counterID.
// Must be called before traffic arrives for that counter, mirroring
// vectorcore-sgw's InitStats — a PERCPU_HASH lookup does not auto-create
// entries.
func (d *XDPDataplane) InitStats(counterID uint32) error {
	n, err := ebpf.PossibleCPU()
	if err != nil {
		return fmt.Errorf("bpf: possible CPU count: %w", err)
	}
	zero := make([]XdpUpfGtpuUpfRuleStats, n)
	if err := d.objs.UpfRuleStats.Update(counterID, zero, ebpf.UpdateNoExist); err != nil && !errors.Is(err, ebpf.ErrKeyExist) {
		return fmt.Errorf("bpf: upf_rule_stats init counter_id=%d: %w", counterID, err)
	}
	return nil
}

// ReadStats reads the per-CPU packet/byte counters for counterID.
func (d *XDPDataplane) ReadStats(counterID uint32) (packets, bytes uint64, ok bool) {
	var perCPU []XdpUpfGtpuUpfRuleStats
	if err := d.objs.UpfRuleStats.Lookup(counterID, &perCPU); err != nil {
		return 0, 0, false
	}
	for _, s := range perCPU {
		packets += s.Packets
		bytes += s.Bytes
	}
	return packets, bytes, true
}

// RemoveStats deletes the stats entry for counterID. Returns nil if absent.
func (d *XDPDataplane) RemoveStats(counterID uint32) error {
	err := d.objs.UpfRuleStats.Delete(counterID)
	if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("bpf: upf_rule_stats delete counter_id=%d: %w", counterID, err)
	}
	return nil
}

// ipToU32 and hostU32ToBE both produce a Go uint32 whose in-memory bytes
// (as cilium/ebpf writes them — a raw struct copy in the host's native
// byte order, little-endian on the x86_64/arm64 targets this project
// builds for) equal the network-byte-order (big-endian) 4 bytes the C
// program's __be32 fields expect and compare directly against wire bytes.
// Concretely: memory bytes [b0,b1,b2,b3] (address order) interpreted as a
// little-endian uint32 is exactly binary.LittleEndian.Uint32([b0,b1,b2,b3])
// — which is what both helpers below compute. Locked in by
// TestByteOrderHelpers in loader_test.go; do not "simplify" this without
// re-verifying against that test, this class of bug is silent (compiles
// and runs, produces wrong wire bytes).
func ipToU32(a netip.Addr) uint32 {
	if !a.IsValid() {
		return 0
	}
	b := a.As4() // network-byte-order (big-endian) IPv4 bytes, e.g. 10.45.0.2 -> [10,45,0,2]
	return binary.LittleEndian.Uint32(b[:])
}

// ip6ToBytes (Stage E Phase 13b) converts an IPv6 netip.Addr to the
// [16]uint8 array both XdpUpfGtpuUpfUlValue.UeIp6 and
// XdpUpfGtpuUpfDl6Key.UeIp6 use. Unlike ipToU32's scalar __be32 fields,
// a fixed byte array has no host/network-endianness ambiguity to correct
// for — cilium/ebpf writes byte-array map fields verbatim, and As16()
// already returns the address in its natural network-byte-order form, so
// this is a direct copy, not a byte-order transform (contrast with
// ipToU32's doc comment, which explains why *that* one needs one).
func ip6ToBytes(a netip.Addr) [16]uint8 {
	if !a.IsValid() {
		return [16]uint8{}
	}
	return a.As16()
}

// hostU32ToBE converts a host-numeric value (e.g. TEID 0x12345678, meant to
// appear on the wire as bytes 12 34 56 78) into the Go uint32 that produces
// those exact bytes when cilium/ebpf writes it into the map in host
// (little-endian) order.
func hostU32ToBE(v uint32) uint32 {
	var be [4]byte
	binary.BigEndian.PutUint32(be[:], v)
	return binary.LittleEndian.Uint32(be[:])
}

// hostU16ToBE is hostU32ToBE's 16-bit analogue, used for upf_dl_key's
// remote_port field (Stage B Phase 8) — the XDP program reads a UDP/TCP
// source port directly off the wire (already network byte order), so the
// Go-side key must be constructed the same way cilium/ebpf will lay it
// out in the map for the two to compare equal.
func hostU16ToBE(v uint16) uint16 {
	var be [2]byte
	binary.BigEndian.PutUint16(be[:], v)
	return binary.LittleEndian.Uint16(be[:])
}

// Close detaches the XDP programs and releases all kernel BPF resources.
func (d *XDPDataplane) Close() error {
	var first error
	for _, l := range d.sgiLinks {
		if l == nil {
			continue
		}
		if err := l.Close(); err != nil && first == nil {
			first = err
		}
	}
	if d.s5uLink != nil {
		if err := d.s5uLink.Close(); err != nil && first == nil {
			first = err
		}
	}
	if err := d.objs.Close(); err != nil && first == nil {
		first = err
	}
	return first
}
