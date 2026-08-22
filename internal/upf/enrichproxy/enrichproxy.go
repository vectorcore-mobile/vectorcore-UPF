// Package enrichproxy implements the HTTP header-injection transform for
// Stage F Phase 14's header enrichment (TS 29.244 Rel-15 §5.2.3/§8.2.67) —
// the piece of logic that runs once the XDP dataplane has already
// redirected a TCP dest-port-80 packet to this UPF's enrichment path (see
// ebpf/xdp_upf_gtpu.c's ACTION_ENRICH comment).
//
// Scope of this package, precisely: the HTTP request-transform logic only
// — given a raw HTTP/1.x request (as bytes) and a header name/value to
// insert, produce the enriched request bytes. This is fully testable
// without any socket, kernel capability, or network I/O, and is exactly
// where the two trust-boundary requirements from this phase's design
// discussion are enforced:
//
//   - the configured header is never left to a subscriber-supplied value:
//     any existing header line matching the configured name (case-
//     insensitively, per RFC 7230 §3.2's "Each header field consists of
//     a case-insensitive field name") is removed before the real value is
//     inserted, so a UE cannot spoof another subscriber's MSISDN by
//     pre-setting the header itself;
//   - HTTPS/TLS traffic is never presented to this package at all — the
//     XDP dataplane only ever redirects TCP dest-port-80 traffic (see
//     ebpf/xdp_upf_gtpu.c), so this package has no HTTPS-handling
//     responsibility and implements none.
//
// DEFERRED to a Phase 14b fix-up (see docs/compliance/phase14-header-
// enrichment.md): the AF_XDP socket-owning runtime component that would
// actually receive redirected frames, do TCP stream reassembly (a real
// TCP flow, not a single packet, needs sequencing/reordering this package
// does not attempt), call this package's Enrich function, and
// re-encapsulate the result as GTP-U toward SGi. This sandbox cannot
// create or exercise a real AF_XDP socket at all — a strictly harder
// kernel-capability requirement than the plain XDP loading this sandbox
// already cannot do (docs/compliance/phase4-xdp-ebpf-dataplane.md) — so
// that component is not implemented this phase. This package is the real,
// tested "brain" that component will call once it exists.
package enrichproxy

import (
	"bytes"
	"fmt"
)

// Enrich inserts headerName: headerValue into a raw HTTP/1.x request,
// removing any existing header line with the same name first (case-
// insensitively) so a subscriber-supplied value can never survive —
// see the package doc comment's trust-boundary note. req must contain at
// least a request line terminated by CRLF; the header section is
// delimited by the first blank line (CRLF CRLF), matching RFC 7230 §3's
// message framing. Anything at or after the blank line (the body, and any
// trailing bytes already read into this buffer) is copied through
// unmodified — this function never re-frames or re-chunks the body.
func Enrich(req []byte, headerName, headerValue string) ([]byte, error) {
	if headerName == "" {
		return nil, fmt.Errorf("enrichproxy: headerName must not be empty")
	}
	headerEnd := bytes.Index(req, []byte("\r\n\r\n"))
	if headerEnd < 0 {
		return nil, fmt.Errorf("enrichproxy: no CRLFCRLF header terminator found in %d bytes", len(req))
	}
	head := req[:headerEnd]
	rest := req[headerEnd+2:] // keep the final CRLF + body, drop only the first CRLF of the pair below

	lines := bytes.Split(head, []byte("\r\n"))
	if len(lines) < 1 {
		return nil, fmt.Errorf("enrichproxy: no request line found")
	}
	requestLine := lines[0]
	nameBytes := []byte(headerName)

	out := make([]byte, 0, len(req)+len(headerName)+len(headerValue)+4)
	out = append(out, requestLine...)
	out = append(out, '\r', '\n')
	for _, line := range lines[1:] {
		if headerNameMatches(line, nameBytes) {
			continue // strip: never trust a subscriber-supplied value for this header
		}
		out = append(out, line...)
		out = append(out, '\r', '\n')
	}
	out = append(out, headerName...)
	out = append(out, ':', ' ')
	out = append(out, headerValue...)
	out = append(out, '\r', '\n')
	out = append(out, rest...)
	return out, nil
}

// headerNameMatches reports whether line (an RFC 7230 §3.2 "field-name:
// field-value" header line) has field-name equal to name, case-
// insensitively, per §3.2's "case-insensitive field name" rule.
func headerNameMatches(line, name []byte) bool {
	colon := bytes.IndexByte(line, ':')
	if colon < 0 {
		return false
	}
	return bytes.EqualFold(bytes.TrimSpace(line[:colon]), name)
}
