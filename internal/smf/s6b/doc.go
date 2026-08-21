// Package s6b implements this SMF's S6b Diameter AAA client (Stage D
// Phase 11), per TS 29.273 Rel-15 (docs/specs/29273-f40.docx) §9.2.2.2
// ("Commands for S6b PMIPv6, GTPv2 or DSMIPv6 Authorization Procedures").
// See docs/compliance/phase11-s2b-s6b.md for the full spec-review constant
// inventory.
//
// # Hard scope boundary: PGW client only, never a 3GPP AAA Server
//
// TS 29.273 §9.2.1: "The PDN-GW to 3GPP AAA server or the PDN GW to 3GPP
// AAA proxy communication shall use the LMA to AAA interface
// functionality defined in IETF RFC 5779" — the PDN GW (this SMF) sends
// AA-Request (AAR) and receives AA-Answer (AAA); it never accepts an AAR
// from anyone or originates an AAA. Same client-only framing as
// internal/smf/gx (PCEF/PCRF) and internal/smf/gy (client/OCS) — this
// package never operates as the AAA server side of S6b.
//
// # Shared Diameter connection infrastructure
//
// Like internal/smf/gx and internal/smf/gy, this package registers as
// another application on the existing shared internal/diameter/peer.Manager
// (see docs/compliance/phase10d-unified-diameter-manager.md for why a
// second, independent Diameter stack per application is wrong) — it does
// not dial its own connection, run its own reconnect loop, or perform its
// own CER/CEA handshake. Whether the 3GPP AAA Server peer is a distinct
// physical node from the PCRF/OCS is immaterial: SelectPeer only ever
// routes an S6b request to a peer that actually advertised S6b's
// Application-Id (16777272) in its own CER.
//
// # Scope cut (see docs/compliance/phase11b-s2b-s6b-integration.md's
// # DEFERRED findings)
//
// AA-Request/AA-Answer (session establishment/authorization) and, as of
// Stage D Phase 11b, Session-Termination-Request/Answer (STR/STA, TS
// 29.273 §9.2.2.3.1/§9.2.2.3.2 — SendSTR) are implemented: an S2b
// session's teardown now notifies the AAA server. RAR/RAA-driven
// re-authorization pushes and AAA-server-initiated
// Abort-Session-Request/Answer (ASR/ASA, §9.2.2.4) are still not — this
// package never accepts an inbound ASR (consistent with the hard scope
// boundary above: this client only ever originates requests toward the
// AAA server, matching the STR/STA and AAR/AAA framing exactly).
package s6b
