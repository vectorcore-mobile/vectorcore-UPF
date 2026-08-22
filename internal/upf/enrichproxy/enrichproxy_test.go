package enrichproxy_test

import (
	"bytes"
	"testing"

	"vectorcore-upf/internal/upf/enrichproxy"
)

// TestEnrich_InsertsHeader is the golden-path case: a request with no
// existing header of the configured name gets it inserted.
func TestEnrich_InsertsHeader(t *testing.T) {
	req := []byte("GET /mmsc HTTP/1.1\r\nHost: mmsc.example.com\r\nUser-Agent: test\r\n\r\n")
	got, err := enrichproxy.Enrich(req, "X-WAP-Network-Client-MSISDN", "15551234567")
	if err != nil {
		t.Fatalf("Enrich: %v", err)
	}
	want := []byte("GET /mmsc HTTP/1.1\r\nHost: mmsc.example.com\r\nUser-Agent: test\r\nX-WAP-Network-Client-MSISDN: 15551234567\r\n\r\n")
	if !bytes.Equal(got, want) {
		t.Fatalf("Enrich() =\n%q\nwant\n%q", got, want)
	}
}

// TestEnrich_StripsSpoofedHeaderBeforeInserting is the trust-boundary
// requirement from this phase's design discussion: a UE that already set
// the target header itself (attempting to spoof another subscriber's
// MSISDN, or simply a client that happens to send a header with the same
// name) must never have that value survive — it is removed, then this
// UPF's own resolved value is inserted, never merged/concatenated with
// the subscriber-supplied one.
func TestEnrich_StripsSpoofedHeaderBeforeInserting(t *testing.T) {
	req := []byte("GET /mmsc HTTP/1.1\r\nHost: mmsc.example.com\r\nX-WAP-Network-Client-MSISDN: 99998887776\r\n\r\n")
	got, err := enrichproxy.Enrich(req, "X-WAP-Network-Client-MSISDN", "15551234567")
	if err != nil {
		t.Fatalf("Enrich: %v", err)
	}
	if bytes.Contains(got, []byte("99998887776")) {
		t.Fatalf("Enrich() output still contains the spoofed value: %q", got)
	}
	if bytes.Count(got, []byte("X-WAP-Network-Client-MSISDN")) != 1 {
		t.Fatalf("Enrich() output has %d instances of the header name, want exactly 1 (no duplicate/merged header): %q",
			bytes.Count(got, []byte("X-WAP-Network-Client-MSISDN")), got)
	}
	if !bytes.Contains(got, []byte("X-WAP-Network-Client-MSISDN: 15551234567")) {
		t.Fatalf("Enrich() output missing the correct resolved value: %q", got)
	}
}

// TestEnrich_StripIsCaseInsensitive proves the strip check matches RFC
// 7230 §3.2's "case-insensitive field name" rule — a UE cannot bypass the
// strip by varying the header name's case.
func TestEnrich_StripIsCaseInsensitive(t *testing.T) {
	req := []byte("GET / HTTP/1.1\r\nHost: h\r\nx-wap-network-client-msisdn: spoofed\r\n\r\n")
	got, err := enrichproxy.Enrich(req, "X-WAP-Network-Client-MSISDN", "15551234567")
	if err != nil {
		t.Fatalf("Enrich: %v", err)
	}
	if bytes.Contains(got, []byte("spoofed")) {
		t.Fatalf("Enrich() output still contains the lowercase-spoofed value: %q", got)
	}
}

// TestEnrich_PreservesBodyUnmodified proves the body (and everything
// after the header/body blank-line separator) is copied through byte-for-
// byte, never re-framed.
func TestEnrich_PreservesBodyUnmodified(t *testing.T) {
	body := "field1=a&field2=b"
	req := []byte("POST /mmsc HTTP/1.1\r\nHost: h\r\nContent-Length: 18\r\n\r\n" + body)
	got, err := enrichproxy.Enrich(req, "X-WAP-Network-Client-MSISDN", "15551234567")
	if err != nil {
		t.Fatalf("Enrich: %v", err)
	}
	if !bytes.HasSuffix(got, []byte(body)) {
		t.Fatalf("Enrich() output does not end with the untouched body %q: %q", body, got)
	}
}

// TestEnrich_NoBlankLineTerminator proves malformed/truncated input (no
// CRLFCRLF header terminator) returns an error rather than panicking or
// silently producing garbage.
func TestEnrich_NoBlankLineTerminator(t *testing.T) {
	req := []byte("GET / HTTP/1.1\r\nHost: h\r\n") // truncated, no blank line
	if _, err := enrichproxy.Enrich(req, "X-Foo", "bar"); err == nil {
		t.Fatal("Enrich accepted input with no header terminator, want error")
	}
}

// TestEnrich_EmptyHeaderName proves a misconfiguration (empty header name)
// is rejected rather than silently inserting a malformed ": value" line.
func TestEnrich_EmptyHeaderName(t *testing.T) {
	req := []byte("GET / HTTP/1.1\r\nHost: h\r\n\r\n")
	if _, err := enrichproxy.Enrich(req, "", "bar"); err == nil {
		t.Fatal("Enrich accepted an empty header name, want error")
	}
}

// TestEnrich_NoExistingHeadersAtAll proves the zero-header-lines edge
// case (request line immediately followed by the blank line) is handled.
func TestEnrich_NoExistingHeadersAtAll(t *testing.T) {
	req := []byte("GET / HTTP/1.1\r\n\r\n")
	got, err := enrichproxy.Enrich(req, "X-Foo", "bar")
	if err != nil {
		t.Fatalf("Enrich: %v", err)
	}
	want := []byte("GET / HTTP/1.1\r\nX-Foo: bar\r\n\r\n")
	if !bytes.Equal(got, want) {
		t.Fatalf("Enrich() =\n%q\nwant\n%q", got, want)
	}
}

func FuzzEnrich(f *testing.F) {
	f.Add([]byte("GET / HTTP/1.1\r\nHost: h\r\n\r\n"), "X-Foo", "bar")
	f.Add([]byte("GET / HTTP/1.1\r\nHost: h\r\nX-Foo: spoofed\r\n\r\nbody"), "X-Foo", "bar")
	f.Add([]byte(""), "X-Foo", "bar")
	f.Add([]byte("\r\n\r\n"), "X-Foo", "bar")
	f.Add([]byte("no headers or terminator at all"), "X-Foo", "bar")
	f.Fuzz(func(t *testing.T, req []byte, name, value string) {
		// Must never panic, regardless of input shape — the only contract.
		_, _ = enrichproxy.Enrich(req, name, value)
	})
}
