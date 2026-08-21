// Package gx implements the SMF's Gx Diameter client (Stage C Phase 9,
// restructured onto internal/diameter/peer in Phase 9c), per TS 29.212
// Rel-15 (docs/specs/29212-f90.doc) and TS 29.213 Rel-15
// (docs/specs/29213-f60.doc, call-flow reference). See
// docs/compliance/phase9-gx-diameter-client.md and
// docs/compliance/phase9c-diameter-peer-manager.md for the full
// spec-review constant inventory and the Phase 9c restructuring rationale.
//
// # Hard scope boundary: PCEF only, never a PCRF
//
// TS 29.212 §5.1: "the PCRF acts as a Diameter server... The PCEF acts as
// the Diameter client". This package implements only the PCEF/client
// side:
//
//   - It initiates outbound connections to configured PCRF peer(s) (for
//     this deployment, a node converging PCRF into the operator's HSS)
//     over TCP or SCTP, with automatic reconnect and priority-based
//     failover across multiple configured peers — via
//     internal/diameter/peer.Manager, this package's connection-management
//     dependency (Stage C Phase 9c).
//   - It sends CCR-I/CCR-U/CCR-T to report session state and request PCC
//     rules, and reactively answers RAR (Re-Auth-Request) with RAA on
//     that same connection when the PCRF pushes a rule change — this is
//     standard, spec-mandated PCEF behavior (TS 29.212 §5.6.4/§5.6.5),
//     not the SMF deciding policy: it only relays what its own configured
//     PCRF peer(s) said into the same QER/dedicated-bearer enforcement
//     mechanics Stage B built (see internal/smf/policy.DynamicRule).
//   - It never initiates RAR toward anyone, never accepts CCR from a
//     downstream PCEF, and makes no policy *decisions* of its own — every
//     PCC rule this package produces was received from the PCRF, not
//     authored here. There is no rule-authoring logic anywhere in this
//     package.
//
// # A more precise claim than Phase 9's, post-9c
//
// internal/diameter/peer.Manager is generically capable of listening for
// inbound Diameter connections (ported in full from vectorcore-mme's own
// shared peer package, gated on Config.BindAddress != "" — see that
// package's doc comment) — this is deliberate, for architectural reuse by
// a future Gy client, not a scope violation of this package. The actual
// guarantee for THIS deployment is narrower and enforced in two places,
// not just asserted here:
//
//  1. cmd/vectorcore-smf/main.go never sets BindAddress when building this
//     Client's peer.Config.
//  2. internal/config/smf.Config.validate() actively rejects any config
//     that sets diameter.bind_addr while gx.enabled is true — this is a
//     load-time hard error, not just an unset default.
//
// So: the capability exists in the shared, reusable package; it is
// structurally disabled for this SMF by both its wiring and its config
// validation. That is the precise claim — not "no such capability exists
// anywhere in the code," which would no longer be true of
// internal/diameter/peer taken on its own.
//
// The underlying RFC 6733 Diameter base protocol (TCP/SCTP transport,
// message/AVP framing, CER/CEA capability exchange, DWR/DWA watchdog) is
// provided by github.com/fiorix/go-diameter/v4 plus
// internal/diameter/peer's connection-management layer, the same pattern
// this project already uses for other generic infra (huma/echo for HTTP,
// cilium/ebpf for BPF loading, layeh.com/radius for RADIUS transport).
// Everything Gx-specific in this package — the AVP dictionary, the
// CCR/CCA/RAR/RAA flows, the AVP-to-policy.DynamicRule mapping — is this
// project's own spec-reviewed, C1-C22-audited code.
package gx
