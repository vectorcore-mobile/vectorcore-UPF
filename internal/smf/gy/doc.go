// Package gy implements the SMF's Gy Diameter Online Charging (OCS)
// client (Stage C Phase 10b), per TS 32.299 Rel-15
// (docs/specs/32299-f70.doc, antiword) and the base RFC 4006 Diameter
// Credit-Control Application (docs/specs/rfc4006.txt) that Gy reuses
// without redefinition — see docs/compliance/phase10b-gy-ocs-client.md
// for the full spec-review constant inventory.
//
// # Hard scope boundary: client only, never an OCS
//
// TS 32.299's Gy is "based on Ro interface" (§4.1.1's own text) — the
// Diameter Credit-Control Application (RFC 4006), where the Network
// Element (this SMF, acting as PCEF) is the Diameter Credit-Control
// Client and the OCS is the Diameter Credit-Control Server. This package
// implements only the client side, mirroring internal/smf/gx's own
// framing precisely:
//
//   - It initiates outbound connections to a configured OCS peer over TCP
//     or SCTP, via internal/diameter/peer.Manager — as of the Stage C
//     fix-up documented in
//     docs/compliance/phase10d-unified-diameter-manager.md, the *same*
//     Manager instance internal/smf/gx registers on, not a separate one.
//     Sharing is safe regardless of whether the OCS and PCRF are the same
//     physical node: internal/diameter/peer.Manager.SelectPeer only ever
//     routes a Gy request to a peer that actually advertised Gy's
//     Application-Id in its own CER, so one shared peer list works for
//     both the converged and the genuinely-separate case without this
//     package needing to know which applies.
//   - It sends CCR-I (session start, requesting an initial quota),
//     CCR-U (usage report + new quota request, triggered by a PFCP
//     Session Report — see internal/smf/pfcpclient.ReportHandler), and
//     CCR-T (session end, final usage report).
//   - It never accepts a Diameter connection (Config.BindAddress stays
//     empty — enforced the same two ways as Gx: this package's own
//     wiring in cmd/vectorcore-smf/main.go, and internal/config/smf.
//     Config.validate()'s hard rejection of diameter.bind_addr while
//     gx.enabled or gy.enabled is true), and it makes no charging
//     *decisions* of its own — every granted quota this package returns
//     came from the OCS, not computed here.
//
// # Scope cut: no RAR/RAA (Re-Auth-Request) support
//
// Unlike Gx, this package does not implement RFC 6733's Re-Auth-Request
// handling — an OCS-initiated mid-session credit action (e.g. forcing an
// early re-authorization) is not modeled this phase. All quota renewal in
// this codebase is PCEF-initiated (CCR-U, triggered by this SMF's own
// PFCP Session Report), which is TS 32.299's primary online-charging flow
// (§5.2.2.3, Session Charging with Reservation) and the only one this
// project's PFCP URR polling model (Stage C Phase 10) drives. Documented
// as a DEFERRED finding, not a silent omission — see the compliance doc.
//
// # No custom AVP dictionary needed
//
// Unlike Gx (a 3GPP vendor-specific Diameter application, Application-Id
// 16777238, requiring internal/smf/gx/dict.go's own AVP dictionary), Gy
// uses the base RFC 4006 Diameter Credit-Control Application directly
// (Auth-Application-Id = 4 — see client.go's constant inventory) with no
// 3GPP-specific AVP extensions this project needs (Multiple-Services-
// Credit-Control, Requested/Granted/Used-Service-Unit, Rating-Group,
// CC-Total-Octets, etc. are all base RFC 4006 AVPs). github.com/fiorix/
// go-diameter/v4's dict.Default already ships a complete "Credit Control"
// dictionary (RFC 4006) alongside its base RFC 6733 dictionary — verified
// directly against the library's diam/dict/default.go and diam/avp/
// codes.go (which independently defines the same AVP codes this
// package's own C19 spec extraction found: CCTotalOctets=421,
// MultipleServicesCreditControl=456, RequestedServiceUnit=437,
// GrantedServiceUnit=431, UsedServiceUnit=446, RatingGroup=432,
// ServiceIdentifier=439, FinalUnitIndication=430, CCRequestNumber=415,
// CCRequestType=416) — cross-validating the spec-extracted values against
// an independent source, not just trusting the library.
package gy
