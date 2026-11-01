package bpf

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"unsafe"

	"vectorcore-upf/internal/upf/neigh"
)

// TestNeighReqLayout ties the bpf2go-generated struct upf_neigh_req (the
// record ebpf/xdp_upf_gtpu.c's request_neigh writes) to the decoder in
// internal/upf/neigh: a record encoded from the generated type, in the
// host byte order the XDP program uses, must decode to the same request.
func TestNeighReqLayout(t *testing.T) {
	if got := unsafe.Sizeof(XdpUpfGtpuUpfNeighReq{}); got != 24 {
		t.Fatalf("sizeof(struct upf_neigh_req) = %d, want 24 (internal/upf/neigh recordLen)", got)
	}
	for _, c := range []struct {
		family uint8
		addr   netip.Addr
	}{{2, netip.MustParseAddr("192.0.2.1")}, {10, netip.MustParseAddr("2001:db8::7")}} {
		rec := XdpUpfGtpuUpfNeighReq{Ifindex: 6, Family: c.family}
		copy(rec.Addr[:], c.addr.AsSlice())
		var buf bytes.Buffer
		if err := binary.Write(&buf, binary.NativeEndian, rec); err != nil {
			t.Fatalf("encode: %v", err)
		}
		got, err := neigh.ParseRequest(buf.Bytes())
		if err != nil || got != (neigh.Request{Ifindex: 6, Addr: c.addr}) {
			t.Fatalf("family %d: decoded %+v, %v; want ifindex 6, %s", c.family, got, err, c.addr)
		}
	}
}
