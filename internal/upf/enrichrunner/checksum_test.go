package enrichrunner

import "testing"

// TestInternetChecksum_KnownVector is RFC 1071 §3's own worked example:
// bytes 0x0001 0xf203 0xf4f5 0xf6f7 sum (one's complement arithmetic) to
// 0xddf2; the transmitted checksum is 0xddf2's one's complement, 0x220d.
func TestInternetChecksum_KnownVector(t *testing.T) {
	data := []byte{0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7}
	got := internetChecksum(data)
	want := uint16(0x220d)
	if got != want {
		t.Fatalf("internetChecksum = 0x%04x, want 0x%04x (RFC 1071 §3 worked example)", got, want)
	}
}

// TestInternetChecksum_SelfVerifies proves the standard checksum
// property: appending a correctly-computed checksum to the data and
// re-running the algorithm over the whole thing yields zero (RFC 1071
// §4(B)'s verification method).
func TestInternetChecksum_SelfVerifies(t *testing.T) {
	data := []byte{0x45, 0x00, 0x00, 0x3c, 0x1c, 0x46, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00, 0xac, 0x10, 0x0a, 0x63, 0xac, 0x10, 0x0a, 0x0c}
	csum := internetChecksum(data)
	data[10] = byte(csum >> 8)
	data[11] = byte(csum)
	if got := internetChecksum(data); got != 0 {
		t.Fatalf("internetChecksum after embedding = 0x%04x, want 0", got)
	}
}

func TestInternetChecksum_OddLength(t *testing.T) {
	// Odd-length input pads the trailing byte as the high octet of a
	// 16-bit word, per RFC 1071 §4(C).
	data := []byte{0x00, 0x01, 0xff}
	got := internetChecksum(data)
	// 0x0001 + 0xff00 = 0xff01; one's complement = 0x00fe.
	want := uint16(0x00fe)
	if got != want {
		t.Fatalf("internetChecksum(odd) = 0x%04x, want 0x%04x", got, want)
	}
}
