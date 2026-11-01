package enrichrunner

import (
	"encoding/binary"
	"testing"
)

// enrichRecord builds a raw ringbuf record matching the C side's struct
// enrich_frame{ __u32 len; __u8 data[enrichMaxFrameLen]; } layout, for
// decodeEnrichFrame to parse.
func enrichRecord(t *testing.T, frameLen uint32, data []byte) []byte {
	t.Helper()
	raw := make([]byte, enrichLenFieldSize+enrichMaxFrameLen)
	binary.NativeEndian.PutUint32(raw[:enrichLenFieldSize], frameLen)
	copy(raw[enrichLenFieldSize:], data)
	return raw
}

func TestDecodeEnrichFrame(t *testing.T) {
	t.Run("typical short frame", func(t *testing.T) {
		payload := []byte("GET / HTTP/1.1\r\n")
		raw := enrichRecord(t, uint32(len(payload)), payload)
		got, err := decodeEnrichFrame(raw)
		if err != nil {
			t.Fatalf("decodeEnrichFrame: %v", err)
		}
		if string(got) != string(payload) {
			t.Fatalf("got %q, want %q", got, payload)
		}
	})

	t.Run("full max-length frame", func(t *testing.T) {
		payload := make([]byte, enrichMaxFrameLen)
		for i := range payload {
			payload[i] = byte(i)
		}
		raw := enrichRecord(t, enrichMaxFrameLen, payload)
		got, err := decodeEnrichFrame(raw)
		if err != nil {
			t.Fatalf("decodeEnrichFrame: %v", err)
		}
		if len(got) != enrichMaxFrameLen {
			t.Fatalf("got length %d, want %d", len(got), enrichMaxFrameLen)
		}
	})

	t.Run("zero-length frame", func(t *testing.T) {
		raw := enrichRecord(t, 0, nil)
		got, err := decodeEnrichFrame(raw)
		if err != nil {
			t.Fatalf("decodeEnrichFrame: %v", err)
		}
		if len(got) != 0 {
			t.Fatalf("got length %d, want 0", len(got))
		}
	})

	t.Run("record shorter than length field", func(t *testing.T) {
		if _, err := decodeEnrichFrame([]byte{1, 2, 3}); err == nil {
			t.Fatal("expected error for record shorter than the length field")
		}
	})

	t.Run("length field exceeds ENRICH_MAX_FRAME_LEN", func(t *testing.T) {
		raw := enrichRecord(t, enrichMaxFrameLen+1, nil)
		if _, err := decodeEnrichFrame(raw); err == nil {
			t.Fatal("expected error for a length field over enrichMaxFrameLen")
		}
	})

	t.Run("length field exceeds actual record size", func(t *testing.T) {
		// A record truncated below what its own len field claims — must
		// not let the slice expression run past the record's real bounds.
		raw := enrichRecord(t, 100, nil)[:enrichLenFieldSize+50]
		if _, err := decodeEnrichFrame(raw); err == nil {
			t.Fatal("expected error when len field exceeds the record's actual size")
		}
	})
}
