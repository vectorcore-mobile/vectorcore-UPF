package gx

import (
	"bytes"
	"sync"

	"github.com/fiorix/go-diameter/v4/diam/dict"
)

// gxDictionaryXML is this project's own Gx application dictionary,
// loaded into dict.Default exactly once per process (see loadDictionary
// below — dict.Parser.Load is NOT safely repeatable for <command>
// definitions, which is also why this dictionary declares none, see the
// comment inside gxDictionaryXML). dict.Default already has the base
// RFC 6733 dictionary, which defines Session-Id, Origin-Host,
// Origin-Realm, Destination-Realm, Destination-Host,
// Auth-Application-Id, CC-Request-Type, CC-Request-Number,
// Subscription-Id(-Type/-Data), Framed-IP-Address, Result-Code,
// Re-Auth-Request-Type, etc. — this dictionary adds only what's
// Gx-specific.
//
// Every AVP code/type and command-code below is quoted and cited in
// docs/compliance/phase9-gx-diameter-client.md's Step 1 constant
// inventory, extracted from docs/specs/29212-f90.doc via
// `strings -e s -n 1` (antiword silently drops this doc's AVP tables and
// message ABNFs, the same documented deviation as TS 24.008's PCO table
// and TS 23.203's QCI table — see internal/gtpv2/pco and
// internal/smf/policy's package doc comments).
//
// Message rule sets below are the full mandatory ({ }) AVP list from each
// command's "Message Format" ABNF (TS 29.212 §5.6.2-§5.6.5) plus the
// optional ([ ]) AVPs this package actually sends or parses — not TS
// 29.212's full optional list, which is far larger and mostly out of this
// phase's documented scope (see the compliance doc's DEFERRED findings).
const gxDictionaryXML = `<?xml version="1.0" encoding="UTF-8"?>
<diameter>
	<application id="16777238" type="auth" name="Gx">
		<!-- TS 29.212 Rel-15 §5.1: "the Application-ID for the Gx
		     Application in the present release is 16777238... vendor
		     identifier assigned by IANA to 3GPP... is 10415." -->
		<vendor id="10415" name="TGPP"/>

		<!-- No <command> blocks: Command-Code 272 (CC, TS 29.212 §5.6.2/
		     §5.6.3) and 258 (RA, §5.6.4/§5.6.5) are already registered in
		     dict.Default by the library's built-in base/RFC 4006
		     dictionaries (Diameter's Command-Code space is shared across
		     applications — Gx reuses the same CC/RA commands RFC 4006's
		     Credit-Control-Application and RFC 6733's base protocol
		     already define, distinguished by Application-Id in the
		     header, not by a second per-application <command> entry).
		     Re-declaring them here fails dict.Parser.Load with
		     "index exists" (verified empirically). This package's own
		     code (client.go) constructs/parses CCR/CCA/RAR/RAA directly
		     via diam.NewRequest/FindAVP rather than relying on the
		     dictionary's per-command AVP rule validation, so this
		     omission has no effect on correctness — only the <avp>
		     definitions below (which dict.Default does NOT already have,
		     since they're Gx/vendor-10415-specific) are actually needed,
		     for correct Grouped/Enumerated/Unsigned32 decoding of
		     inbound AVPs. -->

		<!-- TS 29.212 §5.3.1: "Bearer-Usage AVP (AVP code 1000)... Enumerated" -->
		<avp name="Bearer-Usage" code="1000" must="M,V" may="P" vendor-id="10415">
			<data type="Enumerated">
				<item code="0" name="GENERAL"/>
				<item code="1" name="IMS_Signalling"/>
			</data>
		</avp>

		<!-- §5.3.2: "Charging-Rule-Install AVP (AVP code 1001)... Grouped" -->
		<avp name="Charging-Rule-Install" code="1001" must="M,V" may="P" vendor-id="10415">
			<data type="Grouped">
				<rule avp="Charging-Rule-Definition" required="false"/>
				<rule avp="Charging-Rule-Name" required="false"/>
				<rule avp="Charging-Rule-Base-Name" required="false"/>
				<rule avp="Bearer-Identifier" required="false" max="1"/>
				<rule avp="AVP" required="false"/>
			</data>
		</avp>

		<!-- §5.3.3: "Charging-Rule-Remove AVP (AVP code 1002)... Grouped" -->
		<avp name="Charging-Rule-Remove" code="1002" must="M,V" may="P" vendor-id="10415">
			<data type="Grouped">
				<rule avp="Charging-Rule-Name" required="false"/>
				<rule avp="Charging-Rule-Base-Name" required="false"/>
				<rule avp="AVP" required="false"/>
			</data>
		</avp>

		<!-- §5.3.4: "Charging-Rule-Definition AVP (AVP code 1003)... Grouped" -->
		<avp name="Charging-Rule-Definition" code="1003" must="M,V" may="P" vendor-id="10415">
			<data type="Grouped">
				<rule avp="Charging-Rule-Name" required="true" max="1"/>
				<rule avp="Flow-Information" required="false"/>
				<rule avp="QoS-Information" required="false" max="1"/>
				<rule avp="Precedence" required="false" max="1"/>
				<rule avp="AVP" required="false"/>
			</data>
		</avp>

		<!-- §5.3.5: "Charging-Rule-Base-Name AVP (AVP code 1004)... UTF8String" -->
		<avp name="Charging-Rule-Base-Name" code="1004" must="M,V" may="P" vendor-id="10415">
			<data type="UTF8String"/>
		</avp>

		<!-- §5.3.6: "Charging-Rule-Name AVP (AVP code 1005)... OctetString" -->
		<avp name="Charging-Rule-Name" code="1005" must="M,V" may="P" vendor-id="10415">
			<data type="OctetString"/>
		</avp>

		<!-- referenced by Charging-Rule-Report in CCR (§5.3.18), included
		     only so the CCR rule set above parses; this project does not
		     itself send Charging-Rule-Report content this phase. -->
		<avp name="Charging-Rule-Report" code="1018" must="M,V" may="P" vendor-id="10415">
			<data type="Grouped">
				<rule avp="Charging-Rule-Name" required="false"/>
				<rule avp="AVP" required="false"/>
			</data>
		</avp>

		<!-- §5.3.20: "Bearer-Identifier AVP (AVP code 1020)... OctetString" -->
		<avp name="Bearer-Identifier" code="1020" must="M,V" may="P" vendor-id="10415">
			<data type="OctetString"/>
		</avp>

		<!-- §5.3.27: "IP-CAN-Type AVP (AVP code 1027)... Enumerated" -->
		<avp name="IP-CAN-Type" code="1027" must="M,V" may="P" vendor-id="10415">
			<data type="Enumerated">
				<item code="0" name="3GPP-GPRS"/>
				<item code="5" name="3GPP-EPS"/>
				<item code="6" name="Non-3GPP-EPS"/>
			</data>
		</avp>

		<!-- Audit M-2. TS 29.212 Table 5.3.1: "Event-Trigger | 1006 |
		     5.3.7 | Enumerated | M,V | P"; §5.3.7: "The Event-Trigger AVP
		     (AVP code 1006) is of type Enumerated." -->
		<avp name="Event-Trigger" code="1006" must="M,V" may="P" vendor-id="10415">
			<data type="Enumerated">
				<item code="2" name="RAT_CHANGE"/>
				<item code="7" name="IP-CAN_CHANGE"/>
				<item code="14" name="NO_EVENT_TRIGGERS"/>
			</data>
		</avp>

		<!-- TS 29.212 Table 5.3.1: "RAT-Type | 1032 | 5.3.31 | Enumerated |
		     V | P | M" (must V, must-not M). -->
		<avp name="RAT-Type" code="1032" must="V" must-not="M" may="P" vendor-id="10415">
			<data type="Enumerated"/>
		</avp>

		<!-- TS 29.212 Table 5.3.1: "AN-GW-Address | 1050 | 5.3.49 | Address
		     | V | P | M". -->
		<avp name="AN-GW-Address" code="1050" must="V" must-not="M" may="P" vendor-id="10415">
			<data type="Address"/>
		</avp>

		<!-- TS 29.273 §5.2.3.9 table row: "AN-Trusted | 1503 | 5.2.3.9 |
		     Enumerated | M,V | | P"; "TRUSTED (0)", "UNTRUSTED (1)". -->
		<avp name="AN-Trusted" code="1503" must="M,V" may="P" vendor-id="10415">
			<data type="Enumerated">
				<item code="0" name="TRUSTED"/>
				<item code="1" name="UNTRUSTED"/>
			</data>
		</avp>

		<!-- §5.3.16: "QoS-Information AVP (AVP code 1016)... Grouped" -->
		<avp name="QoS-Information" code="1016" must="M,V" may="P" vendor-id="10415">
			<data type="Grouped">
				<rule avp="QoS-Class-Identifier" required="false" max="1"/>
				<rule avp="Max-Requested-Bandwidth-UL" required="false" max="1"/>
				<rule avp="Max-Requested-Bandwidth-DL" required="false" max="1"/>
				<rule avp="Guaranteed-Bitrate-UL" required="false" max="1"/>
				<rule avp="Guaranteed-Bitrate-DL" required="false" max="1"/>
				<rule avp="Bearer-Identifier" required="false" max="1"/>
				<rule avp="Allocation-Retention-Priority" required="false" max="1"/>
				<rule avp="APN-Aggregate-Max-Bitrate-UL" required="false" max="1"/>
				<rule avp="APN-Aggregate-Max-Bitrate-DL" required="false" max="1"/>
				<rule avp="AVP" required="false"/>
			</data>
		</avp>

		<!-- Audit M-3. §5.3.39: "The APN-Aggregate-Max-Bitrate-DL AVP (AVP
		     code 1040) is of type Unsigned32"; §5.3.40: "The
		     APN-Aggregate-Max-Bitrate-UL AVP (AVP code 1041) is of type
		     Unsigned32". Table 5.3.1 flag rules for both: Must "V", May
		     "P", Should not "M". -->
		<avp name="APN-Aggregate-Max-Bitrate-DL" code="1040" must="V" must-not="M" may="P" vendor-id="10415">
			<data type="Unsigned32"/>
		</avp>
		<avp name="APN-Aggregate-Max-Bitrate-UL" code="1041" must="V" must-not="M" may="P" vendor-id="10415">
			<data type="Unsigned32"/>
		</avp>

		<!-- §5.3.17: "QoS-Class-Identifier AVP (AVP code 1028)... Enumerated...
		     allowed values for the standard QCIs are defined in Table 6.1.7
		     of 3GPP TS 23.203" — reuses internal/smf/policy.StandardQCITable
		     for validation rather than duplicating the value list here. -->
		<avp name="QoS-Class-Identifier" code="1028" must="M,V" may="P" vendor-id="10415">
			<data type="Enumerated">
				<item code="1" name="QCI_1"/>
				<item code="2" name="QCI_2"/>
				<item code="3" name="QCI_3"/>
				<item code="4" name="QCI_4"/>
				<item code="5" name="QCI_5"/>
				<item code="6" name="QCI_6"/>
				<item code="7" name="QCI_7"/>
				<item code="8" name="QCI_8"/>
				<item code="9" name="QCI_9"/>
			</data>
		</avp>

		<!-- Max-Requested-Bandwidth-UL/DL (AVP codes 516/515) are base
		     RFC 4006 Credit-Control AVPs (Unsigned32, bits per second) —
		     TS 29.212 reuses them without redefining the type; not
		     redefined in TS 29.212 itself (no local quoted extract for
		     these two beyond the QoS-Information grouped-AVP table
		     listing them), see the compliance doc. -->
		<avp name="Max-Requested-Bandwidth-UL" code="516" must="M,V" may="P" vendor-id="10415">
			<data type="Unsigned32"/>
		</avp>
		<avp name="Max-Requested-Bandwidth-DL" code="515" must="M,V" may="P" vendor-id="10415">
			<data type="Unsigned32"/>
		</avp>

		<!-- §5.3.25/§5.3.26: "Guaranteed-Bitrate-DL/UL AVP (AVP code
		     1025/1026)... Unsigned32... guaranteed bitrate in bits per
		     second" -->
		<avp name="Guaranteed-Bitrate-DL" code="1025" must="M,V" may="P" vendor-id="10415">
			<data type="Unsigned32"/>
		</avp>
		<avp name="Guaranteed-Bitrate-UL" code="1026" must="M,V" may="P" vendor-id="10415">
			<data type="Unsigned32"/>
		</avp>

		<!-- §5.3.32: "Allocation-Retention-Priority AVP (AVP code
		     1034)... Grouped... { Priority-Level } [ Pre-emption-Capability ]
		     [ Pre-emption-Vulnerability ]" -->
		<avp name="Allocation-Retention-Priority" code="1034" must="M,V" may="P" vendor-id="10415">
			<data type="Grouped">
				<rule avp="Priority-Level" required="true" max="1"/>
				<rule avp="Pre-emption-Capability" required="false" max="1"/>
				<rule avp="Pre-emption-Vulnerability" required="false" max="1"/>
			</data>
		</avp>

		<!-- Priority-Level AVP code per TS 29.212 §5.3.45, Unsigned32,
		     range 1-15 (TS 29.213's QoS mapping annex — see the
		     compliance doc). -->
		<avp name="Priority-Level" code="1046" must="M,V" may="P" vendor-id="10415">
			<data type="Unsigned32"/>
		</avp>

		<!-- §5.3.46: "Pre-emption-Capability AVP (AVP code 1047)...
		     PRE-EMPTION_CAPABILITY_ENABLED (0) ... DISABLED (1)" -->
		<avp name="Pre-emption-Capability" code="1047" must="M,V" may="P" vendor-id="10415">
			<data type="Enumerated">
				<item code="0" name="PRE-EMPTION_CAPABILITY_ENABLED"/>
				<item code="1" name="PRE-EMPTION_CAPABILITY_DISABLED"/>
			</data>
		</avp>

		<!-- §5.3.47: "Pre-emption-Vulnerability AVP (AVP code 1048)...
		     PRE-EMPTION_VULNERABILITY_ENABLED (0) ... DISABLED (1)" -->
		<avp name="Pre-emption-Vulnerability" code="1048" must="M,V" may="P" vendor-id="10415">
			<data type="Enumerated">
				<item code="0" name="PRE-EMPTION_VULNERABILITY_ENABLED"/>
				<item code="1" name="PRE-EMPTION_VULNERABILITY_DISABLED"/>
			</data>
		</avp>

		<!-- §5.3.53: "Flow-Information AVP (AVP code 1058)... Grouped" -->
		<avp name="Flow-Information" code="1058" must="V" must-not="M" may="P" vendor-id="10415">
			<data type="Grouped">
				<rule avp="Flow-Description" required="false" max="1"/>
				<rule avp="Flow-Direction" required="false" max="1"/>
				<rule avp="AVP" required="false"/>
			</data>
		</avp>

		<!-- Flow-Description AVP code 507, type IPFilterRule per TS 29.212
		     (the library's own base dictionary types IPFilterRule as
		     OctetString-compatible; this project only ever reads the
		     protocol/port fields out of it — see mapping.go). -->
		<avp name="Flow-Description" code="507" must="M,V" may="P" vendor-id="10415">
			<data type="OctetString"/>
		</avp>

		<!-- §5.3.65: "Flow-Direction AVP... UNSPECIFIED(0) DOWNLINK(1)
		     UPLINK(2) BIDIRECTIONAL(3)" (Flow-Direction AVP code
		     confirmed as 1080 against the same table listing this
		     package's other 5.3.x AVPs). -->
		<avp name="Flow-Direction" code="1080" must="V" must-not="M" may="P" vendor-id="10415">
			<data type="Enumerated">
				<item code="0" name="UNSPECIFIED"/>
				<item code="1" name="DOWNLINK"/>
				<item code="2" name="UPLINK"/>
				<item code="3" name="BIDIRECTIONAL"/>
			</data>
		</avp>

		<!-- Precedence AVP code 1010, Unsigned32 (TS 29.212 §5.3.11), used
		     only to preserve wire-compatibility of Charging-Rule-Definition
		     parsing; this project does not yet act on multiple
		     precedence-ordered rules (DEFERRED, see compliance doc). -->
		<avp name="Precedence" code="1010" must="M,V" may="P" vendor-id="10415">
			<data type="Unsigned32"/>
		</avp>
	</application>
</diameter>
`

var (
	loadDictOnce sync.Once
	loadDictErr  error
)

// loadDictionary merges gxDictionaryXML into dict.Default, exactly once
// per process: dict.Parser.Load is NOT idempotent for command
// definitions (a second Load of the same XML fails with "index exists"),
// so every caller — Dial, and this package's own tests standing up a
// fake PCRF — must funnel through this sync.Once rather than each
// calling dict.Default.Load directly.
func loadDictionary() error {
	loadDictOnce.Do(func() {
		loadDictErr = dict.Default.Load(bytes.NewReader([]byte(gxDictionaryXML)))
	})
	return loadDictErr
}
