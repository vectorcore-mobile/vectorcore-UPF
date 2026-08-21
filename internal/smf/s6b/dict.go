package s6b

import (
	"bytes"
	"sync"

	"github.com/fiorix/go-diameter/v4/diam/dict"
)

// s6bDictionaryXML registers this package's Application-Id with its
// vendor so go-diameter's CER/CEA capability negotiation (internal to
// github.com/fiorix/go-diameter/v4/diam/sm) recognizes it — without this,
// negotiation fails with RFC 6733 §5.3.2's DIAMETER_NO_COMMON_APPLICATION
// (result code 5010), confirmed empirically while developing this
// package. Mirrors internal/smf/gx/dict.go's stated pattern, but — unlike
// Gx — this package's Application-Id (16777272) is NOT one of the
// applications go-diameter's own dict.Default happens to ship built-in
// (its bundled default dictionary coincidentally includes real 3GPP
// application IDs for Gx/Rx/S6a/S13/SWx, but not S6b), so a <command>
// block for AA-Request/AA-Answer (code 265) is required here too — Gx's
// own comment about re-declaring commands failing with "index exists"
// only applies to an application dict.Default already predefines; S6b
// has no such predefinition, confirmed empirically (without the <command>
// block below, the fake-AAA test peer accepted CER/CEA capability
// negotiation but then closed the connection on receiving the AAR
// itself). Mirrors the exact <command>/<request> rule shape
// dict.Default's own built-in "Rx" application (id 16777236) uses for
// its identical AA-Request/AA-Answer command pair.
//
// The AVP set in requestRules/answerRules below is TS 29.273 Rel-15
// §9.2.2.2.1/§9.2.2.2.2's quoted ABNF (docs/compliance/phase11-s2b-s6b.md's
// Step 1) — every {} mandatory member, plus the [O] members this
// package's client.go actually sends/reads (User-Name, Service-Selection,
// APN-Configuration). No <avp> type definitions are needed beyond that:
// every AVP referenced is a base RFC 6733/RFC 4005/RFC 5779 AVP
// dict.Default already defines with a type, and this package's own code
// constructs/parses the ones it uses directly via diam.NewAVP/FindAVP
// with explicit datatype.* Go values (see client.go) rather than relying
// on the dictionary's per-command rule validation for encoding/decoding
// correctness — the <command> block's job here is solely to make
// go-diameter's dictionary-driven message routing/CER negotiation accept
// AA-Request/AA-Answer under application 16777272 at all.
const s6bDictionaryXML = `<?xml version="1.0" encoding="UTF-8"?>
<diameter>
	<application id="16777272" type="auth" name="S6b">
		<!-- TS 29.273 Rel-15 §9.2.2.2.1: "< AA-Request> ::= < Diameter
		     Header: 265, REQ, PXY, 16777272 >" — vendor 10415 is 3GPP's
		     IANA-assigned enterprise number, the same vendor Gx's
		     dictionary registers under. -->
		<vendor id="10415" name="TGPP"/>
		<!-- RFC 5779 §6.4.1 (Service-Selection is a base-RFC AVP, code
		     493, reused unchanged by TS 29.273): needed here because
		     unlike User-Name (already typed by dict.Default's own
		     application-0 base dictionary), dict.Default has no existing
		     type mapping for Service-Selection's AVP code — confirmed
		     empirically (decoding silently produced an empty/wrong-typed
		     value without this declaration). Diameter AVP wire encoding
		     carries no self-describing data type; the decoder needs a
		     dictionary type lookup by AVP code, exactly like Gx's own
		     custom <avp> declarations exist for the same reason. -->
		<avp name="Service-Selection" code="493" must="M" may="P" must-not="V" may-encrypt="Y">
			<data type="UTF8String"/>
		</avp>
		<command code="265" short="AA" name="AA">
			<request>
				<rule avp="Session-Id" required="true" max="1"/>
				<rule avp="Auth-Application-Id" required="true" max="1"/>
				<rule avp="Origin-Host" required="true" max="1"/>
				<rule avp="Origin-Realm" required="true" max="1"/>
				<rule avp="Destination-Realm" required="true" max="1"/>
				<rule avp="Auth-Request-Type" required="true" max="1"/>
				<rule avp="User-Name" required="false" max="1"/>
				<rule avp="Service-Selection" required="false" max="1"/>
				<rule avp="AVP" required="false"/>
			</request>
			<answer>
				<rule avp="Session-Id" required="true" max="1"/>
				<rule avp="Auth-Application-Id" required="true" max="1"/>
				<rule avp="Auth-Request-Type" required="true" max="1"/>
				<rule avp="Result-Code" required="true" max="1"/>
				<rule avp="Origin-Host" required="true" max="1"/>
				<rule avp="Origin-Realm" required="true" max="1"/>
				<rule avp="Session-Timeout" required="false" max="1"/>
				<rule avp="APN-Configuration" required="false" max="1"/>
				<rule avp="AN-Trusted" required="false" max="1"/>
				<rule avp="AVP" required="false"/>
			</answer>
		</command>
	</application>
</diameter>
`

var (
	loadDictOnce sync.Once
	loadDictErr  error
)

func loadDictionary() error {
	loadDictOnce.Do(func() {
		loadDictErr = dict.Default.Load(bytes.NewReader([]byte(s6bDictionaryXML)))
	})
	return loadDictErr
}
