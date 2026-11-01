// Package smfconfig loads SMF (control-plane) configuration.
//
// This is bootstrap-phase scaffolding: only the fields needed to start the
// process (identity, logging, API, metrics, shutdown) are defined here.
// GTPv2-C (the S5/S8-C access front-end, playing the role TS 29.274 calls
// PGW-C toward an LTE SGW), PFCP, APN, and IPv4 pool configuration are
// added in the phase that implements them, per CLAUDE.md's mandatory phase
// process.
package smfconfig

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"gopkg.in/yaml.v3"

	"vectorcore-upf/internal/ipfilter"
)

const DefaultPath = "/etc/vectorcore/upf/smf.yaml"

type Config struct {
	SMF  SMFConfig   `yaml:"smf"`
	GTPC GTPCConfig  `yaml:"gtpc"`
	APNs []APNConfig `yaml:"apns"`
	// LocalPolicy is a map of named local policy profiles an APN can opt
	// into via its own fallback_local_policy field, for use only when Gx
	// CCR-I fails (internal/smf/policy.FallbackPolicy, internal/smf/attach
	// .Establish). Not a standing/always-on policy source — an APN with no
	// fallback_local_policy set never consults this map at all. See
	// FallbackPolicy's doc comment for the design (RFC 4006 §5.7 CCFH in
	// spirit, local-only) and why this replaced Stage B's original
	// always-on per-APN pcc:/dedicated_bearer: config after the user found
	// no real-world SMF (confirmed against /usr/src/open5gs) carries a
	// standing static PCC config independent of Gx.
	LocalPolicy map[string]LocalPolicyConfig `yaml:"local_policy"`
	PFCP        PFCPConfig                   `yaml:"pfcp"`
	// Diameter is this SMF's single, shared Diameter peer/transport
	// config (Stage C Phase 9c originally, unified across applications by
	// the fix-up documented in
	// docs/compliance/phase10d-unified-diameter-manager.md) — one peer
	// list, one CER/CEA handshake per peer, shared by every Diameter
	// application below (Gx, Gy, S6b — Stage D Phase 11 added S6b to this
	// same shared manager rather than repeating Phase 10b's original
	// mistake, see internal/smf/s6b's doc comment). A peer only needs to
	// advertise the Application-Id an application cares about in its own
	// CER to be selected for that application's requests — internal/
	// diameter/peer.Manager.SelectPeer already filters on this, so one
	// shared peer list is correct whether an operator's PCRF/OCS/AAA
	// Server are the same physical node or genuinely separate ones; this
	// config does not need to know which.
	Diameter DiameterConfig `yaml:"diameter"`
	Gx       GxConfig       `yaml:"gx"`
	Gy       GyConfig       `yaml:"gy"`
	S6b      S6bConfig      `yaml:"s6b"`
	// Radius (Stage C Phase 10c) is the RADIUS accounting client's own
	// server/transport config (RFC 2866) — deliberately not layered onto
	// Diameter above: RADIUS is a different protocol (UDP,
	// shared-secret request/response, no Diameter peer/CER-CEA concept)
	// with its own accounting server, which per the roadmap's own framing
	// ("RADIUS accounting as an accounting-only alternative/complement
	// where Gy isn't used") may be used instead of, or alongside, Gy.
	Radius   RadiusConfig   `yaml:"radius"`
	Logging  LoggingConfig  `yaml:"logging"`
	API      APIConfig      `yaml:"api"`
	Metrics  MetricsConfig  `yaml:"metrics"`
	Shutdown ShutdownConfig `yaml:"shutdown"`
}

// APNConfig is one APN profile. Per CLAUDE.md rule C2, the SMF (unlike
// the APN-agnostic SGW) legitimately owns APN configuration.
type APNConfig struct {
	Name string `yaml:"name"`
	// IPv4Pool is a CIDR (e.g. "10.45.0.0/16") the SMF allocates UE IPv4
	// addresses from for sessions on this APN.
	IPv4Pool string `yaml:"ipv4_pool"`
	// NetworkInstance is the PFCP Network Instance identifier (TS 29.244
	// Rel-15 §8.2.4) sent to the UPF so it can resolve which local SGi
	// interface this APN's traffic uses — see the Phase 4 fix-up addendum
	// in docs/compliance/phase4-xdp-ebpf-dataplane.md. Not a Linux
	// interface name: the SMF may run on a different host than the UPF,
	// which owns that mapping in its own upf.yaml. Defaults to Name if
	// empty (NetworkInstance() resolves this).
	NetworkInstance string `yaml:"network_instance"`
	// DNS is this APN's DNS server IPv4 address list (primary first,
	// optionally a second), offered in the response PCO container per TS
	// 24.008 §10.5.6.3.1 container ID 0x000D ("DNS Server IPv4 Address")
	// when the UE's request PCO contains the corresponding Request
	// container (0x000D, "DNS Server IPv4 Address Request") — Stage A
	// Phase 5. Optional: an APN with no DNS configured simply omits the
	// container from the response (see internal/gtpv2/pco).
	DNS []string `yaml:"dns"`
	// MTU is this APN's IPv4 link MTU in octets, offered in the response
	// PCO container per TS 24.008 §10.5.6.3.1 container ID 0x0010 ("IPv4
	// Link MTU") when requested (0x0010, "IPv4 Link MTU Request") — Stage
	// A Phase 5. 0 (default) means "not offered" — the spec places no
	// numeric range on this field; this project rejects an implausible
	// configured value (see validate()) as a config-sanity check, not a
	// spec requirement.
	MTU int `yaml:"mtu"`
	// PCSCF is this APN's P-CSCF (IMS/VoLTE) IPv4 address list, offered in
	// the response PCO container per TS 24.008 §10.5.6.3.1 container ID
	// 0x000C ("P-CSCF IPv4 Address") when the UE's request PCO contains
	// the corresponding Request container (0x000C, "P-CSCF IPv4 Address
	// Request"). Optional: an APN with no P-CSCF configured simply omits
	// the container from the response (see internal/gtpv2/pco). At most 3
	// addresses — not this project's own local cap like DNS's "at most 2"
	// (see validate()), but the spec's own stated ceiling: "If more than 3
	// instances of the P-CSCF IPv4 Address logical unit are received by
	// the MS then the MS may ignore all but the first 3 instances."
	// P-CSCF IPv6 (container 0x0001) is PCSCFv6 below, added Stage E
	// Phase 13.
	PCSCF []string `yaml:"pcscf"`
	// IPv6Pool is a parent IPv6 prefix (e.g. "2001:db8:45::/48") this
	// APN allocates per-UE /64 prefixes from (Stage E Phase 13, TS
	// 29.274 §8.14's own fixed-/64 rule — see internal/smf/ippool.Pool6).
	// Empty (the default) means this APN accepts PDN Type IPv4 only —
	// PDN Type IPv6/IPv4v6 Create Session Requests are rejected with
	// Cause=Preferred PDN Type Not Supported, same as before this phase.
	IPv6Pool string `yaml:"ipv6_pool"`
	// DNSv6/PCSCFv6 are this APN's IPv6 equivalents of DNS/PCSCF above —
	// TS 24.008 §10.5.6.3.1 containers 0x0003 (DNS Server IPv6 Address)
	// and 0x0001 (P-CSCF IPv6 Address), Stage E Phase 13. Only offered
	// when IPv6Pool is set (meaningless for an IPv4-only APN) and only
	// when the UE's request PCO actually asked for them, same
	// request/configured-gating discipline as every other PCO container
	// this project offers.
	DNSv6   []string `yaml:"dns_v6"`
	PCSCFv6 []string `yaml:"pcscf_v6"`
	// DSCPByQCI maps a QCI value (key, as a string since YAML maps need
	// string/int-convertible keys — parsed as uint8) to a DSCP value
	// (0-63) to mark bearers using that QCI, both on the outer GTP-U
	// header (TS 29.244 §8.2.12 Transport Level Marking) and, as
	// UPF-local behavior with no corresponding wire IE, the inner
	// subscriber IP packet. A QCI not listed here gets no DSCP marking of
	// either kind (see internal/smf/policy.Rule.DSCPForQCI). Always-on,
	// independent of local_policy/fallback_local_policy below — marking
	// applies to whatever QCI is actually in use regardless of whether it
	// came from Gx or a fallback policy.
	DSCPByQCI map[uint8]int `yaml:"dscp_by_qci"`
	// FallbackLocalPolicy names an entry in the top-level local_policy map
	// this APN opts into for Gx CCR-I failure only — empty (the default)
	// or a name that doesn't exist in local_policy is rejected at config
	// load time (see validate()) means no fallback: Gx CCR-I failure
	// always rejects the Create Session. Requires gx.enabled to also be
	// true (see validate()) — see internal/smf/policy.FallbackPolicy's doc
	// comment for the full design and why this project does not carry a
	// standing/always-on static PCC config the way Stage B originally did.
	FallbackLocalPolicy string `yaml:"fallback_local_policy"`
	// Charging is this APN's usage-reporting configuration (Stage C Phase
	// 10) — see ChargingConfig's doc comment.
	Charging ChargingConfig `yaml:"charging"`
	// S6bIMSAuth (Stage D Phase 11, extended to S2a in Phase 12) turns on
	// S6b authorization (internal/smf/s6b, TS 29.273 §9.2.2.2.1) for S2b
	// *and* S2a sessions on this APN — an ePDG- or TWAN-originated Create
	// Session for this APN is rejected (Cause=User Authentication Failed)
	// unless the 3GPP AAA Server authorizes it first. One flag governs
	// both access types deliberately (Stage D Phase 12 decision): S6b's
	// role toward the AAA Server is the same PDN-GW-side authorization
	// per TS 23.402 regardless of whether the non-3GPP access is
	// untrusted (S2b) or trusted (S2a), so a second, access-type-specific
	// flag would just be duplication without a real behavioral
	// distinction to justify it. TS 29.273 does not mandate per-APN vs.
	// global S6b application — this is this project's own config surface
	// (same framing as PCCConfig/ChargingConfig's doc comments: the
	// underlying protocol is spec-derived, the decision of *which APNs*
	// require it is local operator policy). Meaningless for S5/S8-C
	// sessions (S6b is S2b/S2a-specific per TS 23.402); has no effect
	// unless s6b.enabled is also true (see validate()) — the client that
	// would actually perform the authorization must exist.
	S6bIMSAuth bool `yaml:"s6b_imsauth"`

	// HeaderEnrichment (Stage F Phase 14) is this APN's static
	// header-enrichment configuration — TS 29.244 §5.2.3/§8.2.67's Header
	// Enrichment IE, attached to this session's uplink FAR only when
	// enabled. See HeaderEnrichmentConfig's doc comment.
	HeaderEnrichment HeaderEnrichmentConfig `yaml:"header_enrichment"`
}

// HeaderEnrichmentConfig is one APN's static header-enrichment rule (Stage
// F Phase 14, internal/smf/policy.HeaderEnrichmentRule). Enabled defaults
// to false — an APN with no header_enrichment block configured never
// enriches uplink traffic, matching every other per-APN opt-in in this
// struct (Charging, PCC, S6bIMSAuth). Design settled directly with the
// user before implementation: match scope is fixed at uplink TCP port 80
// (cleartext HTTP) only, intended for a dedicated MMSC-facing APN, not
// general internet — no per-destination-host matching this phase.
type HeaderEnrichmentConfig struct {
	Enabled bool `yaml:"enabled"`
	// HeaderName is the HTTP header field name to insert, e.g.
	// "X-WAP-Network-Client-MSISDN" (Cisco StarOS's xheader-format naming
	// convention is the direct real-world precedent this phase's design
	// discussion used). Required when Enabled (see validate()).
	HeaderName string `yaml:"header_name"`
	// SourceAttribute selects which session attribute supplies the
	// header's value. Only "msisdn" is implemented this phase — required
	// when Enabled (see validate()).
	SourceAttribute string `yaml:"source_attribute"`
}

// ChargingConfig is one APN's PFCP usage-reporting (URR) configuration
// (Stage C Phase 10, docs/compliance/phase10-pfcp-urr-usage-reporting.md).
// InitialVolumeQuotaBytes is this APN's local fallback quota — used as-is
// when Gy is disabled for this APN, or when Gy is enabled but its CCR-I
// fails/times out and GyConfig.Fallback is "static" (Stage C Phase 10b,
// mirroring GxConfig.Fallback's own pattern exactly). When Gy succeeds,
// its CCA-I's Granted-Service-Unit is what actually gets provisioned on
// the UPF instead — see internal/smf/gtpc.Handler's Create Session
// ordering.
type ChargingConfig struct {
	Enabled bool `yaml:"enabled"`
	// InitialVolumeQuotaBytes is the total-octet Volume Quota provisioned
	// on the UPF at session establishment when Enabled. Must be positive
	// when Enabled (see validate()) — a zero quota would report usage
	// immediately on the first byte, never a real operator's intent.
	InitialVolumeQuotaBytes uint64 `yaml:"initial_volume_quota_bytes"`
	// RadiusEnabled (Stage C Phase 10c) turns on RADIUS accounting
	// (Start/Interim-Update/Stop, RFC 2866) for this APN's sessions,
	// independent of Enabled above: Enabled gates PFCP URR volume-quota
	// tracking (the mechanism Gy's CCR-U needs), while RadiusEnabled only
	// needs session-lifecycle events (Create/Delete Session) to emit
	// Start/Stop — usage octets in Interim-Update/Stop are best-effort,
	// populated only when Enabled also happens to be true (see
	// internal/smf/radius's package doc comment on why Acct-Input-Octets/
	// Acct-Output-Octets are not sent at all in this phase). An operator
	// can therefore run RADIUS-only (no Gy, no URR quota tracking, just
	// session accounting), Gy-only, or both — matching the roadmap's
	// "accounting-only alternative/complement where Gy isn't used"
	// framing exactly.
	RadiusEnabled bool `yaml:"radius_enabled"`
	// FinalUnitAllowFilters (audit C-4) are IPFilterRules (RFC 6733 §4.3)
	// this APN's subscribers may still reach once the OCS's REDIRECT or
	// RESTRICT_ACCESS takes effect — e.g. DNS, or the top-up portal by
	// address. RFC 4006 §5.6.3: "An entity other than the credit-control
	// server may provision the access device with appropriate IP packet
	// filters ... The access device passes IP packets according to the
	// filter rules that may have been received in the
	// Credit-Control-Answer message in addition to those that may have
	// been configured by the other entity." Applied after the OCS's own
	// rules ("Explicitly signaled redirect or restrict instructions
	// always take precedence over configured ones", §5.6). Each rule has
	// one direction: list "in" (from the UE) and "out" (to the UE) rules.
	FinalUnitAllowFilters []string `yaml:"final_unit_allow_filters"`
}

// LocalPolicyConfig is one named local_policy profile (Stage B Phase 7
// originally, restructured after further design discussion into an
// explicitly opt-in, Gx-CCR-I-failure-only mechanism — see
// internal/smf/policy.FallbackPolicy's doc comment for the full design and
// its RFC 4006 §5.7 CCFH grounding). Per that type's doc comment (quoting
// TS 23.401 §4.7.5's NOTE that "local configuration of PCEF static
// policy... is not subject to standardization"), the *shape* of this
// config is this project's own choice; the *values* an operator puts in
// it (AMBR, dedicated-bearer QCI/GBR/MBR) are still real spec-defined QoS
// concepts (TS 23.401 §4.7.3, TS 29.274 §8.15) being applied, not
// invented.
type LocalPolicyConfig struct {
	// AMBRKbpsUL/DL is this policy's APN-AMBR ceiling in kbps, applied as
	// a cap on the peer-signaled MBR only for a session whose Gx CCR-I
	// failed and whose APN referenced this policy by name — see
	// internal/smf/policy.AMBR.EffectiveMBR's doc comment. 0 means no
	// ceiling (unlimited, or defer entirely to whatever the SGW/MME
	// signaled).
	AMBRKbpsUL uint64 `yaml:"ambr_kbps_ul"`
	AMBRKbpsDL uint64 `yaml:"ambr_kbps_dl"`

	// DedicatedBearer is this policy's dedicated-bearer trigger (Stage B
	// Phase 8). Omitted/zero-QCI means using this policy never creates
	// one — see internal/smf/policy.DedicatedBearerRule's doc comment for
	// the single-dedicated-bearer-per-APN scope cut and the hard "never a
	// PCRF" boundary this stays inside (a static config entry, not a
	// dynamic trigger).
	DedicatedBearer DedicatedBearerConfig `yaml:"dedicated_bearer"`
}

// DedicatedBearerConfig is one APN's static dedicated bearer spec. QCI==0
// means "no dedicated bearer for this APN" (0 is not a valid EPS QCI per
// TS 23.203 Table 6.1.7-A, so it is a safe "unset" sentinel).
type DedicatedBearerConfig struct {
	QCI uint8 `yaml:"qci"`
	// PriorityLevel is the ARP Priority Level per TS 29.274 §8.15's Bearer
	// QoS PL encoding (1-15, lower = higher priority).
	PriorityLevel uint8 `yaml:"priority_level"`
	// PreemptionCapabilityBit/PreemptionVulnerabilityBit are the raw PCI
	// (bit 7) / PVI (bit 1) wire values from TS 29.274 §8.15's Bearer QoS
	// encoding. Resolved as of Stage C Phase 9: TS 29.212 Rel-15 §5.3.46
	// defines "PRE-EMPTION_CAPABILITY_ENABLED (0)" / "...DISABLED (1)",
	// and §5.3.47 defines the parallel "PRE-EMPTION_VULNERABILITY_ENABLED
	// (0)" / "...DISABLED (1)" — i.e. 0 means "enabled" for both, matching
	// this field's raw wire value directly (no inversion). See
	// internal/smf/gx's Allocation-Retention-Priority mapping, which
	// reuses these same two raw values when translating a Gx-installed
	// rule's ARP into this project's dedicated-bearer model. Kept as the
	// raw bit value (0 or 1) rather than a semantically-named boolean so
	// both this static-config path and the Gx path share one
	// representation.
	PreemptionCapabilityBit    uint8 `yaml:"preemption_capability_bit"`
	PreemptionVulnerabilityBit uint8 `yaml:"preemption_vulnerability_bit"`
	// GBRKbpsUL/DL: non-zero marks this a GBR bearer (TS 23.203 Table
	// 6.1.7-A's Resource Type column for the configured QCI should agree
	// — this project does not cross-validate the two at startup, that is
	// an operator config error to catch by inspection).
	GBRKbpsUL uint64 `yaml:"gbr_kbps_ul"`
	GBRKbpsDL uint64 `yaml:"gbr_kbps_dl"`
	// MBRKbpsUL/DL: 0 means "use the GBR value" for a GBR bearer (TS
	// 23.401 §4.7.3: MBR >= GBR), or unlimited for a non-GBR one.
	MBRKbpsUL uint64 `yaml:"mbr_kbps_ul"`
	MBRKbpsDL uint64 `yaml:"mbr_kbps_dl"`
	// Filter is this bearer's single-packet-filter TFT/SDF classification
	// (internal/gtpv2/tft's documented scope cut: protocol + one remote
	// port, "create new TFT" only).
	FilterProtocol   uint8  `yaml:"filter_protocol"`    // IP protocol number (e.g. 17=UDP, 6=TCP); 0 = not set
	FilterRemotePort uint16 `yaml:"filter_remote_port"` // 0 = not set
	// FilterDirection: "downlink", "uplink", or "bidirectional" (default
	// if empty) — see internal/gtpv2/tft.Direction*.
	FilterDirection string `yaml:"filter_direction"`
}

// NetworkInstance returns the APN's Network Instance identifier, defaulting
// to Name when network_instance is not set in config.
func (a APNConfig) NetworkInstanceOrName() string {
	if a.NetworkInstance != "" {
		return a.NetworkInstance
	}
	return a.Name
}

// PFCPConfig configures the SMF's PFCP client toward the UPF (Stage A
// Phase 3, internal/smf/pfcpclient / internal/smf/dataplane.PFCPProvisioner
// — replaces the Phase 2 dataplane.StubProvisioner's static
// upf_s5u_address per CLAUDE.md rule C21).
type PFCPConfig struct {
	// Listen is this SMF's own PFCP UDP bind address.
	Listen string `yaml:"listen"`
	// UPFAddr is the UPF's PFCP listen address (host:port).
	UPFAddr   string        `yaml:"upf_addr"`
	Timers    PFCPTimers    `yaml:"timers"`
	Heartbeat PFCPHeartbeat `yaml:"heartbeat"`
}

// DiameterConfig is this SMF's shared Diameter transport and peer-routing
// configuration (Stage C Phase 9c; unified across every Diameter
// application by the fix-up documented in
// docs/compliance/phase10d-unified-diameter-manager.md) — deliberately
// application-agnostic, matching vectorcore-mme's
// internal/config.DiameterConfig (a read-only structural reference):
// "Peer capability is learned during CER/CEA; applications are
// deliberately not configured here." Which Diameter applications get
// advertised (Gx, Gy) is each application's own config concern (see
// GxConfig/GyConfig below), not this one's — but both share this one
// peer list, CER/CEA handshake, and reconnect loop per configured peer,
// via one internal/diameter/peer.Manager instance
// (cmd/vectorcore-smf/main.go constructs it once and hands it to both
// gx.New and gy.New).
type DiameterConfig struct {
	// OriginHost/OriginRealm identify this SMF as the Diameter client in
	// CER (Capabilities-Exchange-Request) per RFC 6733 §5.3 — shared
	// across every Diameter application this process runs.
	OriginHost  string `yaml:"origin_host"`
	OriginRealm string `yaml:"origin_realm"`
	// BindAddress, left empty (the default and the only value this
	// deployment's shipped config uses), structurally disables the
	// inbound Diameter listener — see internal/diameter/peer.Config's doc
	// comment and internal/smf/gx's/internal/smf/gy's package doc
	// comments for why this matters to the hard PCEF/client-only scope
	// boundary shared by every application on this Manager.
	BindAddress   string `yaml:"bind_addr"`
	BindTransport string `yaml:"bind_transport"` // "tcp" (default) or "sctp"; applies only with bind_addr set
	// RetryDelaySeconds is the outbound peer reconnect backoff
	// (implementation-defined, not spec-fixed) — 0 uses
	// internal/diameter/peer's own default (5s).
	RetryDelaySeconds int `yaml:"retry_delay_seconds"`
	// WatchdogIntervalSeconds is the DWR interval (RFC 6733 §5.5.3,
	// implementation-defined, not spec-fixed) — 0 falls back to
	// internal/diameter/peer's own default (5s). Moved here from the
	// old, per-application GxConfig.WatchdogIntervalSeconds by the
	// unification fix-up: the watchdog is a property of one Diameter
	// connection (internal/diameter/peer.Manager builds one sm.Client per
	// peer, shared by every application on it), not of one application.
	WatchdogIntervalSeconds int                  `yaml:"watchdog_interval_seconds"`
	QoS                     DiameterQoSConfig    `yaml:"qos"`
	Peers                   []DiameterPeerConfig `yaml:"peers"`
}

// DiameterQoSConfig is deliberately process-wide, not per-peer, matching
// internal/diameter/peer.QoSConfig's own doc comment.
type DiameterQoSConfig struct {
	DSCP *int `yaml:"dscp"`
}

// DiameterPeerConfig is one configured outbound Diameter peer (e.g. this
// deployment's converged HSS/PCRF node for Gx). Multiple entries enable
// priority-based failover (internal/diameter/peer.Manager.SelectPeer).
type DiameterPeerConfig struct {
	Name      string `yaml:"name"`
	Address   string `yaml:"address"`
	Transport string `yaml:"transport"` // "tcp" (default) or "sctp"
	Priority  *int   `yaml:"priority"`  // lower wins; nil falls back to config order
}

// GxConfig configures the SMF's Gx Diameter application (Stage C Phase 9,
// internal/smf/gx) toward a PCRF — for this deployment, a node converging
// PCRF into the operator's HSS, configured via DiameterConfig.Peers above.
// Per TS 29.212 Rel-15 §5.1: "the PCEF acts as the Diameter client" — this
// SMF never acts as the Gx server/PCRF (see internal/smf/gx's package doc
// comment for the full boundary statement). Enabled=false (the default)
// means Stage B's static internal/smf/policy rules are the only policy
// source, exactly as before this phase.
type GxConfig struct {
	Enabled bool `yaml:"enabled"`
	// DestinationRealm is the PCRF's Diameter realm, required in CCR per
	// TS 29.212 §5.6.2's message format ({ Destination-Realm }, M).
	DestinationRealm string `yaml:"destination_realm"`
	// RequestTimeoutSeconds bounds how long the SMF waits for a CCA before
	// treating the request as failed (implementation-defined, not
	// spec-fixed — TS 29.212 sets no numeric CCR/CCA timeout).
	RequestTimeoutSeconds int `yaml:"request_timeout_seconds"`
}

// Gx CCR-I failure behavior: reject with Cause=System Failure (matching how
// an unreachable PFCP peer is already treated, Stage A) unless the
// session's APN set fallback_local_policy to a real internal/config/smf
// .Config.LocalPolicy entry, in which case internal/smf/attach.Establish
// falls back to that named policy's AMBR/DedicatedBearer instead. This
// deployment's PCRF is converged into its HSS (see project memory), so
// reject-by-default remains the right default — the user removed the
// original global "gx.fallback: static" option for that reason — but a
// later design discussion (RFC 4006 §5.7's CCFH AVP, and Cisco StarOS's
// own credit-control-failure-handling config, which the user has access to
// but has never needed to use) established that a real per-APN opt-in
// fallback is still a legitimate, narrower mechanism worth keeping. See
// internal/smf/policy.FallbackPolicy's doc comment for the full design.
// Gy's own fallback (internal/config/smf.GyConfig.Fallback) remains a
// separate, untouched mechanism — nothing was said about the OCS being
// part of the same converged infrastructure.

// GyConfig configures the SMF's Gy Diameter Online Charging application
// (Stage C Phase 10b, internal/smf/gy) toward an OCS — configured via
// the same shared Diameter.Peers as Gx (unified by the fix-up documented
// in docs/compliance/phase10d-unified-diameter-manager.md; previously a
// separate diameter_gy.peers list, on the reasoning that nothing
// establishes the OCS is the same physical node as the PCRF — that
// reasoning was correct, but the fix belongs in peer selection, not in
// running a second independent connection stack: a peer only needs to
// advertise Gy's Application-Id in its own CER to be selected for Gy
// requests, regardless of whether it is or isn't the same node as the
// one advertising Gx's). Per TS 32.299 (based on RFC 4006's Diameter
// Credit-Control Application): the Network Element (this SMF, as PCEF)
// is the Diameter Credit-Control Client — this SMF never acts as the
// OCS/server (see internal/smf/gy's package doc comment). Enabled=false
// (the default) means each APN's ChargingConfig.InitialVolumeQuotaBytes
// is the only quota source, exactly as before this phase (Stage C
// Phase 10).
type GyConfig struct {
	Enabled bool `yaml:"enabled"`
	// DestinationRealm is the OCS's Diameter realm, required in CCR per
	// RFC 4006 §5.6.2's message format ({ Destination-Realm }, M).
	DestinationRealm string `yaml:"destination_realm"`
	// RequestTimeoutSeconds bounds how long the SMF waits for a CCA before
	// treating the request as failed (implementation-defined, not
	// spec-fixed).
	RequestTimeoutSeconds int `yaml:"request_timeout_seconds"`
	// Fallback controls Create Session behavior when the OCS is
	// unreachable or CCR-I fails/times out: "reject" (default) fails the
	// Create Session with Cause=System Failure; "static" falls back to
	// the APN's ChargingConfig.InitialVolumeQuotaBytes instead. Mirrors
	// GxConfig.Fallback's own documented-local-decision framing exactly —
	// TS 32.299 describes the OCS-reachable case, not OCS-failure
	// handling.
	Fallback string `yaml:"fallback"`
	// FilterLists (audit C-4) names the IPFilterRule lists an OCS's
	// Filter-Id may reference in a Final-Unit-Indication. RFC 7155 §4.4.7:
	// "The Filter-Id AVP ... contains the name of the filter list for this
	// user"; RFC 4006 §8.34: it "can be used to reference an IP filter
	// list installed in the access device by means other than the
	// Diameter credit-control application, e.g., locally configured".
	FilterLists map[string][]string `yaml:"filter_lists"`
	// FinalUnitValiditySeconds (audit C-4) is how long a REDIRECT or
	// RESTRICT_ACCESS restriction lasts before the SMF asks the OCS again
	// when the OCS's answer carries no Validity-Time. RFC 4006 §5.6.2 says
	// that answer "MUST include the Validity-Time AVP"; this covers an OCS
	// that omits it. A local value, not a spec one. Default (and 0) 300.
	FinalUnitValiditySeconds int `yaml:"final_unit_validity_seconds"`
}

// FinalUnitValidity is FinalUnitValiditySeconds with its default applied.
func (g GyConfig) FinalUnitValidity() time.Duration {
	if g.FinalUnitValiditySeconds <= 0 {
		return 300 * time.Second
	}
	return time.Duration(g.FinalUnitValiditySeconds) * time.Second
}

// S6bConfig configures the SMF's S6b Diameter AAA client (Stage D Phase
// 11, internal/smf/s6b, TS 29.273 §9.2.2.2). Enabled=false (the default)
// means the S2b front-end's Create Session path skips S6b authorization
// entirely — see internal/smf/gtpc's doc comment for why this has no
// "static fallback" the way Gx/Gy do: S6b failure with a Client
// configured always rejects.
type S6bConfig struct {
	Enabled bool `yaml:"enabled"`
	// DestinationRealm is the 3GPP AAA Server's Diameter realm, required
	// in AAR per TS 29.273 §9.2.2.2.1's message format ({ Destination-Realm }, M).
	DestinationRealm string `yaml:"destination_realm"`
	// RequestTimeoutSeconds bounds how long the SMF waits for an AAA
	// before treating the request as failed (implementation-defined, not
	// spec-fixed).
	RequestTimeoutSeconds int `yaml:"request_timeout_seconds"`
}

// RadiusConfig configures the SMF's RADIUS accounting client (Stage C
// Phase 10c, internal/smf/radius, RFC 2866) toward one accounting server.
// Per RFC 2866 §1's "Client/Server Model": "A Network Access Server (NAS)
// operates as a client of the RADIUS accounting server" — this SMF is the
// NAS/client role; it never operates as an accounting server (see
// internal/smf/radius's package doc comment). Enabled=false (the default)
// means RADIUS accounting is off entirely, regardless of any APN's
// ChargingConfig.RadiusEnabled.
type RadiusConfig struct {
	Enabled bool `yaml:"enabled"`
	// ServerAddr is the accounting server's host:port. RFC 2866's own
	// Implementation Note: "The officially assigned port number for
	// RADIUS Accounting is 1813" (the early-deployment 1646 conflicts
	// with another registered service and is not used here).
	ServerAddr string `yaml:"server_addr"`
	// Secret is the shared secret RFC 2866 §3 uses to compute the
	// Request/Response Authenticator (an MD5 hash over Code+Identifier+
	// Length+16 zero octets+attributes+Secret) — never sent on the wire
	// itself.
	Secret string `yaml:"secret"`
	// TimeoutSeconds bounds how long the client waits for an
	// Accounting-Response before giving up on a single attempt. RFC 2866
	// §2: "It is recommended that the client continue attempting to send
	// the Accounting-Request packet until it receives an acknowledgement,
	// using some form of backoff... Retry and fallback algorithms are the
	// topic of current research and are not specified in detail in this
	// document" — so this project's own retry count/backoff (see
	// internal/smf/radius.Client) is an implementation choice, not a
	// spec-mandated one.
	TimeoutSeconds int `yaml:"timeout_seconds"`
}

type PFCPTimers struct {
	// T1ResponseSeconds is the T1 retransmission interval per TS 29.244
	// Rel-15 §7.6 (implementation-defined, not spec-fixed).
	T1ResponseSeconds int `yaml:"t1_response_seconds"`
	// N1Requests is the N1 retransmission count per TS 29.244 Rel-15 §7.6.
	N1Requests int `yaml:"n1_requests"`
}

type PFCPHeartbeat struct {
	IntervalSeconds int `yaml:"interval_seconds"`
	// MaxPathFailureSeconds is how long the SMF keeps its sessions while
	// Heartbeat Requests to the UPF go unanswered before releasing them
	// (audit H-1, TS 23.007 Rel-15 §20.2.1 "operator configurable maximum
	// path failure duration", §20.2.9.2). 0 releases them at the first
	// failure. Keep it below the UPF's pfcp.heartbeat.cp_unreachable_seconds,
	// so the SMF gives up first and the UPF never deletes sessions the SMF
	// still holds.
	MaxPathFailureSeconds int `yaml:"max_path_failure_seconds"`
}

// PathManagementConfig configures GTPv2-C path management toward the SGW,
// ePDG and TWAN peers (audit H-1, TS 23.007 Rel-15 §20). Implementation
// choices except the 60 s floor on EchoIntervalSeconds, which is §20.1:
// "an Echo Request shall not be sent more often than every 60 s on each
// path".
type PathManagementConfig struct {
	// Enabled turns Echo Request probing on. Restart detection from the
	// Recovery IE in peer messages is always on.
	Enabled bool `yaml:"enabled"`
	// EchoIntervalSeconds is the probe interval; a peer heard from within
	// it is not probed (§20.1's recommendation).
	EchoIntervalSeconds int `yaml:"echo_interval_seconds"`
	// MaxPathFailureSeconds is how long a peer's PDN connections are kept
	// after its path fails (§20.2.1); 0 releases them at once.
	MaxPathFailureSeconds int `yaml:"max_path_failure_seconds"`
}

// GTPCConfig configures the GTPv2-C S5/S8-C access front-end (the role TS
// 29.274 calls PGW-C toward an LTE SGW). Stage A Phase 1 only needs the
// UDP listen address and the T3-RESPONSE/N3-REQUESTS retransmission
// parameters (TS 29.274 Rel-15 §7.6 — implementation-defined, not
// spec-fixed values); session-lifecycle-specific config arrives with that
// phase.
// GTPCConfig configures the single, shared GTPv2-C access front-end
// listener (internal/smf/gtpc) — one UDP socket serving S5/S8-C, S2b, and
// S2a together, per the gtpc-consolidation-and-collision-key-fix.md
// fix-up. S5C's Listen/Timers are that one shared socket's config (the
// name is kept for continuity with Stage A's config layout — it is no
// longer S5/S8-C-specific). S2B/S2A are now just per-access-type enable
// flags: an inbound Create Session Request declaring that access type's
// F-TEID Interface Type is accepted only if the corresponding flag is
// true, and rejected (Cause=Request Rejected) otherwise — dispatch is by
// declared Interface Type read from the message itself, not by which
// socket it arrived on (there is only one), matching /usr/src/open5gs's
// own SMF architecture (confirmed by reading its src/smf/s5c-handler.c,
// which serves all three the same way).
type GTPCConfig struct {
	S5C S5CConfig `yaml:"s5c"`
	// S2B (Stage D Phase 11) enables the untrusted-WLAN/VoWiFi access
	// type (peer: an ePDG, TS 23.402's S2b architecture) on the shared
	// listener above.
	S2B S2BConfig `yaml:"s2b"`
	// S2A (Stage D Phase 12) enables the trusted-WLAN access type (peer:
	// a TWAN/TWAG, TS 23.402's S2a architecture) on the shared listener
	// above.
	S2A S2AConfig `yaml:"s2a"`
	// QoS configures outer-packet DSCP marking for this GTPv2-C access
	// front-end's own control-plane traffic. Nested here (not top-level)
	// because it is GTP-C-specific content, not a shared/general QoS
	// namespace — matches how Diameter's own QoS marking correctly lives
	// under diameter.qos (Phase 9c) rather than a bare top-level key.
	QoS QoSConfig `yaml:"qos"`
	// PathManagement is GTPv2-C Echo path management toward every peer
	// (audit H-1).
	PathManagement PathManagementConfig `yaml:"path_management"`
}

type S5CConfig struct {
	// Listen must be a concrete, single, routable IP:port this process
	// binds to — never a wildcard (0.0.0.0, or :: for IPv6). This same IP
	// is also what gets advertised to GTPv2-C peers in the Sender F-TEID
	// IE (TS 29.274 §8.22) on Create Session Response, so a wildcard bind
	// would have nothing valid to advertise: "0.0.0.0" is not a usable
	// destination address a peer could send a response to. There is
	// deliberately no separate "advertised IP" field — this deployment
	// only ever wants one IP here, so listen and advertised are the same
	// value by construction (see validate()'s wildcard rejection).
	Listen string       `yaml:"listen"`
	Timers TimersConfig `yaml:"timers"`
}

// S2BConfig enables/disables the S2b (ePDG/VoWiFi) access type (Stage D
// Phase 11) on the shared GTPv2-C listener (GTPCConfig.S5C). No Listen/
// Timers of its own as of the gtpc-consolidation-and-collision-key-fix.md
// fix-up — there is only one socket, and one set of T3/N3 retransmission
// timers for it (GTPCConfig.S5C.Timers), shared by every access type.
type S2BConfig struct {
	Enabled bool `yaml:"enabled"`
}

// S2AConfig enables/disables the S2a (trusted WLAN) access type (Stage D
// Phase 12) on the shared GTPv2-C listener — same shape/rationale as
// S2BConfig.
type S2AConfig struct {
	Enabled bool `yaml:"enabled"`
}

type TimersConfig struct {
	// T3ResponseSeconds is the T3-RESPONSE retransmission interval per TS
	// 29.274 Rel-15 §7.6.
	T3ResponseSeconds int `yaml:"t3_response_seconds"`
	// N3Requests is the N3-REQUESTS retransmission count per TS 29.274
	// Rel-15 §7.6.
	N3Requests int `yaml:"n3_requests"`
}

// QoSConfig configures outer-packet DSCP marking. Not a 3GPP wire-format
// concern; matches vectorcore-sgw's qos.outer_marking config shape.
type QoSConfig struct {
	OuterMarking OuterMarkingConfig `yaml:"outer_marking"`
}

type OuterMarkingConfig struct {
	GTPC DSCPConfig `yaml:"gtpc"`
}

type DSCPConfig struct {
	Enabled bool `yaml:"enabled"`
	DSCP    int  `yaml:"dscp"`
}

type SMFConfig struct {
	NodeID string     `yaml:"node_id"`
	PLMN   PLMNConfig `yaml:"plmn"`
	// RecoveryStateDir is the directory holding the one file this process
	// persists across restarts: the GTPv2-C restart counter
	// (internal/smf/recovery). Not session/subscriber state — SQLite
	// session persistence was removed (see
	// docs/compliance/persistence-removal.md); this field kept the old
	// "state_dir" name after that removal even though it no longer holds
	// general state, which is why it was renamed here. Defaults to
	// /var/lib/vectorcore-upf if empty.
	RecoveryStateDir string `yaml:"recovery_state_dir"`
}

type PLMNConfig struct {
	MCC string `yaml:"mcc"`
	MNC string `yaml:"mnc"`
}

type LoggingConfig struct {
	Level string `yaml:"level"`
	File  string `yaml:"file"`
}

type APIConfig struct {
	Listen string `yaml:"listen"`
}

type MetricsConfig struct {
	Listen string `yaml:"listen"`
}

type ShutdownConfig struct {
	TimeoutSeconds int `yaml:"timeout_seconds"`
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	cfg := Default()
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("invalid config %q: %w", path, err)
	}
	return cfg, nil
}

func Default() *Config {
	return &Config{
		GTPC: GTPCConfig{
			S5C: S5CConfig{
				// No default: must be a specific, routable IP (never a
				// wildcard), so it is always required from the operator's
				// own config rather than silently defaulted — see
				// validate()'s wildcard rejection.
				Timers: TimersConfig{T3ResponseSeconds: 3, N3Requests: 5},
			},
			PathManagement: PathManagementConfig{Enabled: true, EchoIntervalSeconds: 60, MaxPathFailureSeconds: 120},
		},
		PFCP: PFCPConfig{
			Listen:    "0.0.0.0:8805",
			Timers:    PFCPTimers{T1ResponseSeconds: 3, N1Requests: 5},
			Heartbeat: PFCPHeartbeat{IntervalSeconds: 10, MaxPathFailureSeconds: 30},
		},
		Diameter: DiameterConfig{
			WatchdogIntervalSeconds: 30,
		},
		Gx: GxConfig{
			RequestTimeoutSeconds: 5,
		},
		Gy: GyConfig{
			RequestTimeoutSeconds:    5,
			Fallback:                 "reject",
			FinalUnitValiditySeconds: 300,
		},
		Radius: RadiusConfig{
			TimeoutSeconds: 5,
		},
		Logging:  LoggingConfig{Level: "info"},
		API:      APIConfig{Listen: "0.0.0.0:8080"},
		Metrics:  MetricsConfig{Listen: "0.0.0.0:9090"},
		Shutdown: ShutdownConfig{TimeoutSeconds: 5},
	}
}

func (c *Config) validate() error {
	if c.SMF.NodeID == "" {
		return fmt.Errorf("smf.node_id must be set")
	}
	if c.GTPC.S5C.Listen == "" {
		return fmt.Errorf("gtpc.s5c.listen must be set")
	}
	// gtpc.s5c.listen must be a concrete, single IP:port — never a
	// wildcard bind. This same IP doubles as the control-plane IP
	// advertised in Sender F-TEID IEs (TS 29.274 §8.22), so a wildcard
	// (0.0.0.0, or :: for IPv6) would leave nothing valid to advertise:
	// it is not a usable destination address a peer could send a
	// response to, and this deployment never wants more than one IP
	// here anyway. Collapsed from a separate smf.control_plane_ip field
	// per the user's explicit decision.
	listenHost, _, err := net.SplitHostPort(c.GTPC.S5C.Listen)
	if err != nil {
		return fmt.Errorf("gtpc.s5c.listen %q must be a host:port address: %w", c.GTPC.S5C.Listen, err)
	}
	listenAddr, err := netip.ParseAddr(listenHost)
	if err != nil || !listenAddr.Is4() {
		return fmt.Errorf("gtpc.s5c.listen %q must have a valid IPv4 host", c.GTPC.S5C.Listen)
	}
	if listenAddr.IsUnspecified() {
		return fmt.Errorf("gtpc.s5c.listen %q must be a specific IP, never a wildcard bind (0.0.0.0) — this same IP is advertised to GTPv2-C peers in the Sender F-TEID IE, so a wildcard leaves nothing valid to advertise", c.GTPC.S5C.Listen)
	}
	if c.GTPC.S5C.Timers.T3ResponseSeconds <= 0 {
		return fmt.Errorf("gtpc.s5c.timers.t3_response_seconds must be positive")
	}
	if c.GTPC.S5C.Timers.N3Requests <= 0 {
		return fmt.Errorf("gtpc.s5c.timers.n3_requests must be positive")
	}
	// TS 23.007 Rel-15 §20.1: "an Echo Request shall not be sent more
	// often than every 60 s on each path".
	if pm := c.GTPC.PathManagement; pm.Enabled && pm.EchoIntervalSeconds < 60 {
		return fmt.Errorf("gtpc.path_management.echo_interval_seconds must be at least 60 (TS 23.007 §20.1)")
	}
	if c.GTPC.PathManagement.MaxPathFailureSeconds < 0 {
		return fmt.Errorf("gtpc.path_management.max_path_failure_seconds must not be negative")
	}
	// S2B/S2A (Stage D Phases 11/12): no per-access-type Listen/Timers to
	// validate any more — they run on the shared gtpc.s5c listener above,
	// gated purely by their own Enabled flag.
	if c.GTPC.QoS.OuterMarking.GTPC.Enabled && (c.GTPC.QoS.OuterMarking.GTPC.DSCP < 0 || c.GTPC.QoS.OuterMarking.GTPC.DSCP > 63) {
		return fmt.Errorf("gtpc.qos.outer_marking.gtpc.dscp must be in range 0-63")
	}
	if len(c.APNs) == 0 {
		return fmt.Errorf("at least one apns entry must be configured")
	}
	seen := make(map[string]struct{}, len(c.APNs))
	for _, apn := range c.APNs {
		if apn.Name == "" {
			return fmt.Errorf("apns: name must be set")
		}
		if _, dup := seen[apn.Name]; dup {
			return fmt.Errorf("apns: duplicate name %q", apn.Name)
		}
		seen[apn.Name] = struct{}{}
		if _, err := netip.ParsePrefix(apn.IPv4Pool); err != nil {
			return fmt.Errorf("apns: %q ipv4_pool %q: %w", apn.Name, apn.IPv4Pool, err)
		}
		if apn.IPv6Pool != "" {
			prefix, err := netip.ParsePrefix(apn.IPv6Pool)
			if err != nil {
				return fmt.Errorf("apns: %q ipv6_pool %q: %w", apn.Name, apn.IPv6Pool, err)
			}
			if !prefix.Addr().Is6() || prefix.Addr().Is4In6() {
				return fmt.Errorf("apns: %q ipv6_pool %q is not an IPv6 prefix", apn.Name, apn.IPv6Pool)
			}
			if prefix.Bits() > 64 {
				return fmt.Errorf("apns: %q ipv6_pool %q is longer than /64 — cannot contain a whole UE /64 prefix (TS 29.274 §8.14's fixed /64)", apn.Name, apn.IPv6Pool)
			}
		}
		if len(apn.DNSv6) > 0 && apn.IPv6Pool == "" {
			return fmt.Errorf("apns: %q dns_v6 set but ipv6_pool is empty — IPv6 PCO content has no PDN context to be offered in", apn.Name)
		}
		for _, d := range apn.DNSv6 {
			if addr, err := netip.ParseAddr(d); err != nil || !addr.Is6() || addr.Is4In6() {
				return fmt.Errorf("apns: %q dns_v6 entry %q must be a valid IPv6 address", apn.Name, d)
			}
		}
		if len(apn.PCSCFv6) > 3 {
			return fmt.Errorf("apns: %q pcscf_v6: at most 3 addresses per TS 24.008 §10.5.6.3.1's own stated ceiling, got %d", apn.Name, len(apn.PCSCFv6))
		}
		if len(apn.PCSCFv6) > 0 && apn.IPv6Pool == "" {
			return fmt.Errorf("apns: %q pcscf_v6 set but ipv6_pool is empty — IPv6 PCO content has no PDN context to be offered in", apn.Name)
		}
		for _, p := range apn.PCSCFv6 {
			if addr, err := netip.ParseAddr(p); err != nil || !addr.Is6() || addr.Is4In6() {
				return fmt.Errorf("apns: %q pcscf_v6 entry %q must be a valid IPv6 address", apn.Name, p)
			}
		}
		if len(apn.DNS) > 2 {
			return fmt.Errorf("apns: %q dns: at most 2 servers supported this phase, got %d", apn.Name, len(apn.DNS))
		}
		for _, d := range apn.DNS {
			if addr, err := netip.ParseAddr(d); err != nil || !addr.Is4() {
				return fmt.Errorf("apns: %q dns entry %q must be a valid IPv4 address", apn.Name, d)
			}
		}
		if len(apn.PCSCF) > 3 {
			return fmt.Errorf("apns: %q pcscf: at most 3 addresses per TS 24.008 §10.5.6.3.1's own stated ceiling, got %d", apn.Name, len(apn.PCSCF))
		}
		for _, p := range apn.PCSCF {
			if addr, err := netip.ParseAddr(p); err != nil || !addr.Is4() {
				return fmt.Errorf("apns: %q pcscf entry %q must be a valid IPv4 address", apn.Name, p)
			}
		}
		// 68 = RFC 791's minimum IPv4 MTU; 65535 = the TS 24.008 field's
		// 2-octet ceiling. Not spec-mandated bounds, just config sanity.
		if apn.MTU != 0 && (apn.MTU < 68 || apn.MTU > 65535) {
			return fmt.Errorf("apns: %q mtu %d must be 0 (unset) or in range 68-65535", apn.Name, apn.MTU)
		}
		for qci, dscp := range apn.DSCPByQCI {
			if dscp < 0 || dscp > 63 {
				return fmt.Errorf("apns: %q dscp_by_qci[%d] must be in range 0-63", apn.Name, qci)
			}
		}
		if apn.S6bIMSAuth && !c.S6b.Enabled {
			return fmt.Errorf("apns: %q s6b_imsauth requires s6b.enabled to also be true", apn.Name)
		}
		if apn.Charging.Enabled && apn.Charging.InitialVolumeQuotaBytes == 0 {
			return fmt.Errorf("apns: %q charging.initial_volume_quota_bytes must be positive when charging.enabled is true", apn.Name)
		}
		for _, r := range apn.Charging.FinalUnitAllowFilters {
			if _, err := ipfilter.Parse(r); err != nil {
				return fmt.Errorf("apns: %q charging.final_unit_allow_filters: %w", apn.Name, err)
			}
		}
		if apn.Charging.RadiusEnabled && !c.Radius.Enabled {
			return fmt.Errorf("apns: %q charging.radius_enabled requires radius.enabled to also be true", apn.Name)
		}
		if apn.HeaderEnrichment.Enabled {
			if apn.HeaderEnrichment.HeaderName == "" {
				return fmt.Errorf("apns: %q header_enrichment.header_name must be set when header_enrichment.enabled is true", apn.Name)
			}
			if apn.HeaderEnrichment.SourceAttribute != "msisdn" {
				return fmt.Errorf("apns: %q header_enrichment.source_attribute must be \"msisdn\" (the only implemented source attribute), got %q", apn.Name, apn.HeaderEnrichment.SourceAttribute)
			}
		}
		// fallback_local_policy (see internal/smf/policy.FallbackPolicy's
		// doc comment): requires gx.enabled — there is no Gx to fail
		// without it, so a fallback would never fire, a likely operator
		// mistake worth catching at load time rather than leaving a silent
		// no-op — and the name must resolve to a real local_policy entry.
		if apn.FallbackLocalPolicy != "" {
			if !c.Gx.Enabled {
				return fmt.Errorf("apns: %q fallback_local_policy %q requires gx.enabled to also be true (there is no Gx to fail without it)", apn.Name, apn.FallbackLocalPolicy)
			}
			if _, ok := c.LocalPolicy[apn.FallbackLocalPolicy]; !ok {
				return fmt.Errorf("apns: %q fallback_local_policy %q does not match any local_policy entry", apn.Name, apn.FallbackLocalPolicy)
			}
		}
	}
	for name, lp := range c.LocalPolicy {
		if db := lp.DedicatedBearer; db.QCI != 0 {
			switch db.FilterDirection {
			case "", "downlink", "uplink", "bidirectional":
			default:
				return fmt.Errorf("local_policy: %q dedicated_bearer.filter_direction %q must be one of: downlink, uplink, bidirectional", name, db.FilterDirection)
			}
			if db.PriorityLevel != 0 && (db.PriorityLevel < 1 || db.PriorityLevel > 15) {
				return fmt.Errorf("local_policy: %q dedicated_bearer.priority_level must be 0 (unset) or in range 1-15 per TS 29.274 §8.15", name)
			}
			if db.PreemptionCapabilityBit > 1 {
				return fmt.Errorf("local_policy: %q dedicated_bearer.preemption_capability_bit must be 0 or 1", name)
			}
			if db.PreemptionVulnerabilityBit > 1 {
				return fmt.Errorf("local_policy: %q dedicated_bearer.preemption_vulnerability_bit must be 0 or 1", name)
			}
			if db.FilterProtocol == 0 && db.FilterRemotePort == 0 {
				return fmt.Errorf("local_policy: %q dedicated_bearer requires at least one of filter_protocol/filter_remote_port (internal/gtpv2/tft requires a non-empty packet filter)", name)
			}
		}
	}
	if c.PFCP.Listen == "" {
		return fmt.Errorf("pfcp.listen must be set")
	}
	if c.PFCP.UPFAddr == "" {
		return fmt.Errorf("pfcp.upf_addr must be set")
	}
	if c.PFCP.Timers.T1ResponseSeconds <= 0 {
		return fmt.Errorf("pfcp.timers.t1_response_seconds must be positive")
	}
	if c.PFCP.Timers.N1Requests <= 0 {
		return fmt.Errorf("pfcp.timers.n1_requests must be positive")
	}
	if c.PFCP.Heartbeat.IntervalSeconds <= 0 {
		return fmt.Errorf("pfcp.heartbeat.interval_seconds must be positive")
	}
	if c.PFCP.Heartbeat.MaxPathFailureSeconds < 0 {
		return fmt.Errorf("pfcp.heartbeat.max_path_failure_seconds must not be negative")
	}
	// Diameter.* is validated once, shared by Gx, Gy, and S6b (unified by
	// the fix-up documented in
	// docs/compliance/phase10d-unified-diameter-manager.md, extended to
	// S6b directly in Stage D Phase 11 rather than repeating that
	// mistake) — any application being enabled requires the one shared
	// peer list/identity to be usable, since cmd/vectorcore-smf/main.go
	// constructs exactly one internal/diameter/peer.Manager whenever any
	// of them is enabled.
	if c.Gx.Enabled || c.Gy.Enabled || c.S6b.Enabled {
		if len(c.Diameter.Peers) == 0 {
			return fmt.Errorf("diameter.peers must have at least one entry when gx.enabled, gy.enabled, or s6b.enabled is true")
		}
		for i, p := range c.Diameter.Peers {
			if p.Name == "" {
				return fmt.Errorf("diameter.peers[%d].name must be set", i)
			}
			if p.Address == "" {
				return fmt.Errorf("diameter.peers[%d].address must be set", i)
			}
			switch p.Transport {
			case "", "tcp", "sctp":
			default:
				return fmt.Errorf("diameter.peers[%d].transport %q must be one of: tcp, sctp", i, p.Transport)
			}
		}
		if c.Diameter.OriginHost == "" {
			return fmt.Errorf("diameter.origin_host must be set when gx.enabled, gy.enabled, or s6b.enabled is true")
		}
		if c.Diameter.OriginRealm == "" {
			return fmt.Errorf("diameter.origin_realm must be set when gx.enabled, gy.enabled, or s6b.enabled is true")
		}
		// BindAddress must stay empty for this deployment: it is the
		// hard-boundary switch that structurally disables the shared
		// peer.Manager's inbound Diameter listener (internal/smf/gx's,
		// internal/smf/gy's, and internal/smf/s6b's package doc
		// comments; internal/diameter/peer.Config's doc comment). Guards
		// every application now that they share one Manager — never
		// relaxed by any of their own config.
		if c.Diameter.BindAddress != "" {
			return fmt.Errorf("diameter.bind_addr must not be set: this SMF is a Gx/Gy/S6b Diameter client only, never a Diameter server — see internal/smf/gx's, internal/smf/gy's, and internal/smf/s6b's hard scope boundary")
		}
	}
	if c.Gx.Enabled {
		if c.Gx.DestinationRealm == "" {
			return fmt.Errorf("gx.destination_realm must be set when gx.enabled is true")
		}
		if c.Gx.RequestTimeoutSeconds <= 0 {
			return fmt.Errorf("gx.request_timeout_seconds must be positive when gx.enabled is true")
		}
		// No global gx.fallback option any more: CCR-I failure rejects the
		// Create Session (Cause=System Failure) unless the session's own
		// APN opted into a named fallback_local_policy — see the comment
		// above GyConfig's Fallback field (search "Gx CCR-I failure
		// behavior") and internal/smf/policy.FallbackPolicy's doc comment
		// for the full design.
	}
	if c.Gy.Enabled {
		if c.Gy.DestinationRealm == "" {
			return fmt.Errorf("gy.destination_realm must be set when gy.enabled is true")
		}
		if c.Gy.RequestTimeoutSeconds <= 0 {
			return fmt.Errorf("gy.request_timeout_seconds must be positive when gy.enabled is true")
		}
		switch c.Gy.Fallback {
		case "reject", "static":
		default:
			return fmt.Errorf("gy.fallback %q must be one of: reject, static", c.Gy.Fallback)
		}
		if c.Gy.FinalUnitValiditySeconds < 0 {
			return fmt.Errorf("gy.final_unit_validity_seconds must not be negative (0 = the default, 300)")
		}
		for name, rules := range c.Gy.FilterLists {
			for _, r := range rules {
				if _, err := ipfilter.Parse(r); err != nil {
					return fmt.Errorf("gy.filter_lists[%q]: %w", name, err)
				}
			}
		}
	}
	if c.S6b.Enabled {
		if c.S6b.DestinationRealm == "" {
			return fmt.Errorf("s6b.destination_realm must be set when s6b.enabled is true")
		}
		if c.S6b.RequestTimeoutSeconds <= 0 {
			return fmt.Errorf("s6b.request_timeout_seconds must be positive when s6b.enabled is true")
		}
	}
	if c.Radius.Enabled {
		if c.Radius.ServerAddr == "" {
			return fmt.Errorf("radius.server_addr must be set when radius.enabled is true")
		}
		if c.Radius.Secret == "" {
			return fmt.Errorf("radius.secret must be set when radius.enabled is true")
		}
		if c.Radius.TimeoutSeconds <= 0 {
			return fmt.Errorf("radius.timeout_seconds must be positive when radius.enabled is true")
		}
	}
	if c.API.Listen == "" {
		return fmt.Errorf("api.listen must be set")
	}
	if c.Metrics.Listen == "" {
		return fmt.Errorf("metrics.listen must be set")
	}
	if c.Shutdown.TimeoutSeconds <= 0 {
		return fmt.Errorf("shutdown.timeout_seconds must be positive")
	}
	return nil
}
