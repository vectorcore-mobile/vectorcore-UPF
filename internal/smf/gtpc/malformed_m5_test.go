package gtpc_test

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"vectorcore-upf/internal/gtpv2/ie"
	"vectorcore-upf/internal/gtpv2/message"
	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/gtpc"
)

// Audit M-5: TS 29.274 §7.7 — a request with a protocol error is
// answered, never silently dropped.

// csIEs is a valid S5/S8 Create Session Request's IEs; mutate swaps one.
func csIEs(mutate func([]*ie.IE) []*ie.IE) []*ie.IE {
	ies := []*ie.IE{
		ie.NewIMSI("001010000000901"),
		ie.NewRATType(ie.RATTypeEUTRAN),
		ie.NewFTEID(0, ie.IFTypeS5S8CSGW, 0x7777, netip.MustParseAddr("10.1.1.1")),
		ie.NewAPN("internet"),
		ie.NewPDNType(ie.PDNTypeIPv4),
		ie.NewBearerContext(0, ie.NewEBI(5), ie.NewBearerQoS(0, 9, 0, 9, 0, 0, 0, 0)),
	}
	if mutate != nil {
		ies = mutate(ies)
	}
	return ies
}

func replace(typ uint8, with *ie.IE) func([]*ie.IE) []*ie.IE {
	return func(ies []*ie.IE) []*ie.IE {
		for i, x := range ies {
			if x.Type == typ {
				ies[i] = with
			}
		}
		return ies
	}
}

// protocolError decodes a reject: header, Cause value, offending IE type
// and instance (TS 29.274 Figure 8.4-1: "a(n+1) | Type of the offending
// IE", length 0, then Spare/Instance).
func protocolError(t *testing.T, raw []byte) (message.Header, uint8, uint8, uint8, bool) {
	t.Helper()
	h, ies, err := message.Parse(raw)
	if err != nil {
		t.Fatalf("Parse response: %v", err)
	}
	c := ie.FindFirst(ies, ie.TypeCause)
	if c == nil || len(c.Value) < 2 {
		t.Fatalf("response without a Cause: % x", raw)
	}
	if len(c.Value) < 6 {
		return h, c.Value[0], 0, 0, false
	}
	if c.Value[3] != 0 || c.Value[4] != 0 {
		t.Fatalf("offending IE length % x, want 0", c.Value[3:5])
	}
	return h, c.Value[0], c.Value[2], c.Value[5] & 0x0F, true
}

func TestCreateSession_ProtocolErrorsAnswered(t *testing.T) {
	s := newTestServerWith(t, "10.45.0.0/28", []*gtpc.APN{{Name: "internet"}}, dataplane.NewStubProvisioner(testUPFAddr))
	for _, c := range []struct {
		name          string
		mutate        func([]*ie.IE) []*ie.IE
		cause         uint8
		offendingType uint8
	}{
		{"IMSI not TBCD (§7.7.8)", replace(ie.TypeIMSI, &ie.IE{Type: ie.TypeIMSI, Value: []byte{0x10, 0xAB}}), ie.CauseMandatoryIEIncorrect, ie.TypeIMSI},
		{"IMSI empty (§7.7.8)", replace(ie.TypeIMSI, &ie.IE{Type: ie.TypeIMSI}), ie.CauseMandatoryIEIncorrect, ie.TypeIMSI},
		{"APN label past its end (§7.7.8)", replace(ie.TypeAPN, &ie.IE{Type: ie.TypeAPN, Value: []byte{9, 'i', 'n'}}), ie.CauseMandatoryIEIncorrect, ie.TypeAPN},
		{"PDN Type shorter than its fixed octet (§7.7.7)", replace(ie.TypePDNType, &ie.IE{Type: ie.TypePDNType}), ie.CauseInvalidLength, ie.TypePDNType},
		{"Sender F-TEID malformed (§7.7.8)", replace(ie.TypeFTEID, &ie.IE{Type: ie.TypeFTEID, Value: []byte{0x80}}), ie.CauseMandatoryIEIncorrect, ie.TypeFTEID},
		{"APN missing (§7.7.6)", func(ies []*ie.IE) []*ie.IE { return append(ies[:3], ies[4:]...) }, ie.CauseMandatoryIEMissing, ie.TypeAPN},
	} {
		seq := uint32(0x1200 + len(c.name)) // distinct per case: the same seq is a retransmission (§7.6)
		t.Run(c.name, func(t *testing.T) {
			raw, _ := message.Marshal(message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeCreateSessionRequest, SequenceNumber: seq}, csIEs(c.mutate))
			h, cause, typ, inst, has := protocolError(t, s.sendRecvRaw(t, raw))
			if h.MessageType != message.MsgTypeCreateSessionResponse || h.SequenceNumber != seq {
				t.Fatalf("response type %d seq %#x", h.MessageType, h.SequenceNumber)
			}
			if cause != c.cause || !has || typ != c.offendingType || inst != 0 {
				t.Fatalf("Cause %d offending %d/%d (%v), want %d with %d/0", cause, typ, inst, has, c.cause, c.offendingType)
			}
			wantTEID := uint32(0x7777) // §5.5.2: the peer's TEID when it can be read
			if c.offendingType == ie.TypeFTEID {
				wantTEID = 0
			}
			if h.TEID != wantTEID {
				t.Fatalf("header TEID %#x, want %#x", h.TEID, wantTEID)
			}
		})
	}
	if s.handler.Sessions().Len() != 0 {
		t.Fatal("a malformed request created a session")
	}
}

// TestRequest_IEInvalidLengthAnswered: an IE whose Length runs past the
// message is "Invalid length" with the offending IE (§7.7.7); a Delete
// Session Request's reject goes to the session's peer TEID.
func TestRequest_IEInvalidLengthAnswered(t *testing.T) {
	s := newTestServerWith(t, "10.45.0.0/28", []*gtpc.APN{{Name: "internet"}}, dataplane.NewStubProvisioner(testUPFAddr))
	cause, ies := acceptedCause(t, s.sendRecvRaw(t, buildCSReq(1, "001010000000902", "internet", ie.PDNTypeIPv4, 0xAAA1, ie.IFTypeS5S8CSGW)))
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("Create Session cause %d", cause)
	}
	smfTEID := smfControlTEID(t, ies)

	// A trailing Indication IE (type 77, instance 2) claiming 9 octets.
	trailer := []byte{ie.TypeIndication, 0x00, 0x09, 0x02, 0x00}
	for _, c := range []struct {
		name     string
		msgType  uint8
		teid     uint32
		respType uint8
		wantTEID uint32
	}{
		{"Create Session", message.MsgTypeCreateSessionRequest, 0, message.MsgTypeCreateSessionResponse, 0},
		{"Delete Session", message.MsgTypeDeleteSessionRequest, smfTEID, message.MsgTypeDeleteSessionResponse, 0xAAA1},
		{"Modify Bearer", message.MsgTypeModifyBearerRequest, smfTEID, message.MsgTypeModifyBearerResponse, 0xAAA1},
	} {
		t.Run(c.name, func(t *testing.T) {
			raw, _ := message.Marshal(message.Header{Version: 2, HasTEID: true, MessageType: c.msgType, TEID: c.teid, SequenceNumber: 77}, nil)
			raw = append(raw, trailer...)
			binary.BigEndian.PutUint16(raw[2:4], uint16(len(raw)-4))
			h, cause, typ, inst, has := protocolError(t, s.sendRecvRaw(t, raw))
			if h.MessageType != c.respType || h.SequenceNumber != 77 || h.TEID != c.wantTEID {
				t.Fatalf("response type %d seq %d TEID %#x", h.MessageType, h.SequenceNumber, h.TEID)
			}
			if cause != ie.CauseInvalidLength || !has || typ != ie.TypeIndication || inst != 2 {
				t.Fatalf("Cause %d offending %d/%d (%v), want 67 with Indication/2", cause, typ, inst, has)
			}
		})
	}
	if s.handler.Sessions().Len() != 1 {
		t.Fatal("a malformed Delete Session Request released the session")
	}
}

// TestRequest_MessageInvalidLength: §7.7.3 — a request whose GTP Length
// runs past the packet is answered "Invalid length"; an Echo Request is
// exempt (silently discarded).
func TestRequest_MessageInvalidLength(t *testing.T) {
	s := newTestServerWith(t, "10.45.0.0/28", []*gtpc.APN{{Name: "internet"}}, dataplane.NewStubProvisioner(testUPFAddr))
	raw := buildCSReq(5, "001010000000903", "internet", ie.PDNTypeIPv4, 0xAAA2, ie.IFTypeS5S8CSGW)
	binary.BigEndian.PutUint16(raw[2:4], uint16(len(raw)-4+10))
	h, cause, _, _, has := protocolError(t, s.sendRecvRaw(t, raw))
	if h.MessageType != message.MsgTypeCreateSessionResponse || h.SequenceNumber != 5 || h.TEID != 0 || cause != ie.CauseInvalidLength || has {
		t.Fatalf("response type %d seq %d TEID %#x cause %d offending %v", h.MessageType, h.SequenceNumber, h.TEID, cause, has)
	}

	rc := uint8(1)
	echo, _ := message.MarshalEchoRequest(6, &rc)
	binary.BigEndian.PutUint16(echo[2:4], uint16(len(echo)-4+10))
	if _, err := s.raw.Write(echo); err != nil {
		t.Fatal(err)
	}
	_ = s.raw.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, err := s.raw.Read(make([]byte, 512)); err == nil {
		t.Fatalf("Echo Request with a bad length answered (%d bytes)", n)
	}
}
