package gtpc

// Audit H-1: GTPv2-C peer restart detection and path management (TS
// 23.007 Rel-15 §18, §20.1, §20.2.1, §17.1A.1), and the release of every
// session when the UPF has lost them (§17.1A.4).

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"vectorcore-upf/internal/gtpv2/ie"
	"vectorcore-upf/internal/gtpv2/message"
	"vectorcore-upf/internal/panicguard"
	"vectorcore-upf/internal/smf/session"
)

// peerState is what this SMF keeps about one GTPv2-C peer (an SGW, ePDG
// or TWAN), identified by its control-plane IP address.
type peerState struct {
	// restart is the peer's remote Restart counter — TS 23.007 Rel-15 §18:
	// "A GTP-C entity shall maintain two Restart counters: - in volatile
	// memory a remote Restart counter of a peer with which the entity is
	// in contact". hasRestart is false until one is received.
	restart    uint8
	hasRestart bool
	// lastHeard is when anything last arrived from the peer: a request, or
	// a response to an Echo Request.
	lastHeard time.Time
	// downSince is when the path to the peer was found down; zero while
	// it is up.
	downSince time.Time
}

// peerTable holds peerState by peer IP. Safe for concurrent use.
type peerTable struct {
	mu    sync.Mutex
	peers map[netip.Addr]*peerState
}

func newPeerTable() *peerTable {
	return &peerTable{peers: make(map[netip.Addr]*peerState)}
}

// restartCompare compares a received Restart counter with the stored one,
// "taking the integer roll-over into account" (TS 23.007 Rel-15 §18):
// serial-number arithmetic on the one-octet counter (TS 29.274 Rel-15
// §8.5, Figure 8.5-1 "The Recovery (Restart Counter) is encoded as 1
// octet"). A received value up to 127 steps ahead is newer, one up to 128
// steps behind is older.
func restartCompare(stored, received uint8) (newer, older bool) {
	d := received - stored
	return d != 0 && d < 128, d >= 128
}

// observe records that ip was heard from, with its Recovery IE if the
// message carried one, and reports whether the peer has restarted. TS
// 23.007 Rel-15 §18, for a Recovery IE received from a peer:
//   - "If no previous value was stored the Restart counter value received
//     in the Echo Response or in the GTP-C message shall be stored for the
//     peer."
//   - "If the value of a Restart counter previously stored for a peer is
//     smaller than the Restart counter value received ..., taking the
//     integer roll-over into account, this indicates that the entity that
//     sent the Echo Response or the GTP-C message has restarted. The
//     received, new Restart counter value shall be stored by the receiving
//     entity, replacing the value previously stored for the peer."
//   - "If the value of a Restart counter previously stored for a peer is
//     larger than the Restart counter value received ..., this indicates a
//     possible race condition (newer message arriving before the older
//     one). The received new Restart counter value shall be discarded and
//     an error may be logged."
//
// wasDown reports that the path had been marked down.
func (t *peerTable) observe(ip netip.Addr, recovery *ie.IE, now time.Time) (restarted, wasDown bool, stored, received uint8, raced bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	p := t.peers[ip]
	if p == nil {
		p = &peerState{}
		t.peers[ip] = p
	}
	p.lastHeard = now
	wasDown = !p.downSince.IsZero()
	p.downSince = time.Time{}
	if recovery == nil {
		return false, wasDown, 0, 0, false
	}
	v, err := recovery.RecoveryValue()
	if err != nil {
		return false, wasDown, 0, 0, false
	}
	if !p.hasRestart {
		p.restart, p.hasRestart = v, true
		return false, wasDown, v, v, false
	}
	newer, older := restartCompare(p.restart, v)
	stored = p.restart
	if newer {
		p.restart = v
	}
	return newer, wasDown, stored, v, older
}

// heardWithin reports whether ip was heard from within d of now with its
// path up.
func (t *peerTable) heardWithin(ip netip.Addr, d time.Duration, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	p := t.peers[ip]
	return p != nil && p.downSince.IsZero() && now.Sub(p.lastHeard) < d
}

// markDown records an Echo Request to ip, sent at sent, going unanswered,
// and returns how long the path has been down at now: from the first
// unanswered request of the outage, not from when the transport gave up
// on it T3 × N3 later.
func (t *peerTable) markDown(ip netip.Addr, sent, now time.Time) (down time.Duration, first bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	p := t.peers[ip]
	if p == nil {
		p = &peerState{}
		t.peers[ip] = p
	}
	if p.downSince.IsZero() {
		p.downSince = sent
		first = true
	}
	return now.Sub(p.downSince), first
}

// forget drops ip's state once its sessions are released for a path
// failure, so a later contact starts afresh.
func (t *peerTable) forget(ip netip.Addr) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.peers, ip)
}

// observePeer runs peer restart detection for an inbound request before
// it is dispatched. TS 23.007 Rel-15 §18: "The restart counter signalled
// in the GTP-C message is associated with the GTP-C entity identified by
// the sender's F-TEID ... for control plane if present in the message,
// otherwise (e.g. in echo request message) it is associated with the
// GTP-C entity identified by the source IP address of the message." A
// restarted peer's PDN connections are released before the request is
// handled, so a Create Session Request that carried the new counter is
// not released with them.
func (h *Handler) observePeer(addr *net.UDPAddr, raw []byte) {
	_, ies, err := message.Parse(raw)
	if err != nil {
		return // the message handler reports it
	}
	ip, ok := netip.AddrFromSlice(addr.IP)
	if !ok {
		return
	}
	ip = ip.Unmap()
	if f := ie.FindFirst(ies, ie.TypeFTEID); f != nil {
		if v, err := f.FTEIDValue(); err == nil && v.IPv4.IsValid() {
			ip = v.IPv4
		}
	}
	h.notePeer(ip, ie.FindFirst(ies, ie.TypeRecovery))
}

// notePeer applies peerTable.observe's verdict.
func (h *Handler) notePeer(ip netip.Addr, recovery *ie.IE) {
	restarted, wasDown, stored, received, raced := h.peers.observe(ip, recovery, time.Now())
	if wasDown {
		h.log.Info("GTPv2-C: path to peer restored", "peer", ip)
	}
	if raced {
		h.log.Error("GTPv2-C: older Restart counter from peer discarded", "peer", ip, "stored", stored, "received", received)
	}
	if !restarted {
		return
	}
	// TS 23.007 Rel-15 §17.1A.1: "When a PGW detects that a peer
	// ePDG/peer TWAN has restarted it shall delete all PDN connection
	// table data/MM bearer contexts associated with the peer node that
	// fails as well as freeing any internal PGW resources associated with
	// those PDN connections. The PGW may optionally perform other
	// implementation specific actions such as messages to clear other
	// external resources (e.g. PCC messages)." For a peer SGW the PGW
	// "shall either: - proceed as specified above ...; or - follow the
	// procedures specified in clause 27" — clause 27 (SGW restoration) is
	// not supported, so the first.
	n := h.releasePeerSessions(ip)
	h.log.Warn("GTPv2-C: peer restarted (newer Restart counter) — its PDN connections released", "peer", ip, "previous", stored, "received", received, "sessions", n)
}

// releasePeerSessions releases, locally, every PDN connection of the peer
// at ip and returns how many: no GTPv2-C signalling (the peer has
// restarted or is unreachable), but the UPF, PCRF, OCS, AAA and RADIUS
// state is released as on any release. Sessions leave the session table
// before this returns; the external releases run in the background so
// the caller (often the handler of the peer's next request) is not held
// up.
//
// The peer of a session is Session.SGWControlFTEID's address, for every
// access type: "The PGW will have the identity of SGW/ePDG/TWAN currently
// in use for a PDN connection available in the PGW's PDN connection
// table" (§17.1A.1 NOTE).
func (h *Handler) releasePeerSessions(ip netip.Addr) int {
	gone := h.sessions.RemoveWhere(func(s *session.Session) bool { return s.SGWControlFTEID.IPv4 == ip })
	if len(gone) > 0 {
		go func() {
			for _, s := range gone {
				func() {
					// Audit M-9: one failing release must not stop the
					// others, nor the SMF.
					defer panicguard.Recover(h.log, "peer-restart release", "imsi", s.IMSI)
					h.releaseSession(s)
				}()
			}
		}()
	}
	return len(gone)
}

// RunPathManagement probes each peer that has PDN connections with an
// Echo Request every interval until ctx is cancelled (audit H-1). TS
// 23.007 Rel-15 §20.1: a GTPv2 entity "shall probe the liveliness of each
// peer with which it is in contact by sending an Echo Request messages
// ... an Echo Request shall not be sent more often than every 60 s on each
// path" (config validation enforces interval ≥ 60 s), and "It is
// recommended that GTPv2 Echo Request should be sent only when a GTP-C
// entity has not received any GTP response message for a previously sent
// request message on the GTP-C path for, an implementation dependent
// period of time" — here, a peer heard from within the last interval is
// not probed.
//
// §20.2.1: the transport's T3-RESPONSE/N3-REQUESTS retransmission is the
// failure counter ("The path shall be considered to be down if the
// counter exceeds N3-REQUESTS"). On a path failure "the network node
// should notify the failure via the Operation and Maintenance system"
// (an error log) and may "maintain the PDN connections ... during an
// operator configurable maximum path failure duration. The network node
// shall delete the maintained resources if the path is still down when
// this duration expires." That duration is maxPathFailure (0: delete at
// once). A message from the peer in the meantime marks the path up again.
func (h *Handler) RunPathManagement(ctx context.Context, interval, maxPathFailure time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			h.ProbePeers(ctx, interval, maxPathFailure)
		}
	}
}

// ProbePeers runs one round of RunPathManagement, probing peers in
// parallel (each Echo may take T3 × N3).
func (h *Handler) ProbePeers(ctx context.Context, interval, maxPathFailure time.Duration) {
	conn := h.conn_()
	if conn == nil {
		return
	}
	targets := make(map[netip.Addr]struct{})
	for _, s := range h.sessions.All() {
		if s.SGWControlFTEID.IPv4.IsValid() {
			targets[s.SGWControlFTEID.IPv4] = struct{}{}
		}
	}
	var wg sync.WaitGroup
	for ip := range targets {
		if h.peers.heardWithin(ip, interval, time.Now()) {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer panicguard.Recover(h.log, "GTPv2-C path probe", "peer", ip)
			h.probePeer(ctx, conn, ip, maxPathFailure)
		}()
	}
	wg.Wait()
}

func (h *Handler) probePeer(ctx context.Context, conn connSender, ip netip.Addr, maxPathFailure time.Duration) {
	// Recovery is M in Echo Request, TS 29.274 Rel-15 Table 7.1.1-1:
	// "Recovery | M |  | Recovery | 0".
	rc := h.recoveryC.Value()
	raw, err := message.MarshalEchoRequest(conn.AllocSeq(), &rc)
	if err != nil {
		h.log.Error("GTPv2-C: failed to marshal Echo Request", "error", err)
		return
	}
	sent := time.Now() // the path was down, at the latest, from this unanswered request
	respRaw, err := conn.Send(ctx, &net.UDPAddr{IP: ip.AsSlice(), Port: peerPort}, raw)
	if ctx.Err() != nil {
		return
	}
	if err == nil {
		if hdr, ies, perr := message.Parse(respRaw); perr == nil && hdr.MessageType == message.MsgTypeEchoResponse {
			h.notePeer(ip, message.ParseEchoResponse(hdr, ies).Recovery)
			return
		}
		h.log.Warn("GTPv2-C: invalid Echo Response from peer", "peer", ip)
	}
	down, first := h.peers.markDown(ip, sent, time.Now())
	if first {
		h.log.Error("GTPv2-C: path failure — peer did not answer Echo Request", "peer", ip, "error", err)
	}
	if down < maxPathFailure {
		return
	}
	h.peers.forget(ip)
	n := h.releasePeerSessions(ip)
	h.log.Error("GTPv2-C: path to peer down past the maximum path failure duration — its PDN connections released", "peer", ip, "down_for", down.Round(time.Second), "sessions", n)
}

// connSender is the part of transport.Conn path management uses.
type connSender interface {
	AllocSeq() uint32
	Send(ctx context.Context, addr *net.UDPAddr, raw []byte) ([]byte, error)
}

// upfLossNotifyParallel bounds the Delete Bearer Requests in flight after
// a UPF loss. Not a 3GPP value.
const upfLossNotifyParallel = 32

// ReleaseAllUPFSessionsLost implements pfcpclient.SessionsLostHandler
// (audit H-1): the UPF has lost every PFCP session of this SMF. TS 23.007
// Rel-15 §17.1A.4 lets the PGW-C restore them ("may start restoring Sx
// sessions"), but the restored uplink F-TEIDs would be new ones the UPF
// chooses (F-TEID allocation is in the UPF, UP Function Features FTUP),
// and no PGW-initiated GTPv2-C procedure can give the access peer a new
// PGW S5/S8-U or S2a/S2b-U F-TEID. So each PDN connection is released:
// the access peer gets a Delete Bearer Request with the LBI — TS 29.274
// Rel-15 Table 7.2.9.2-1: "If the request corresponds to the bearer
// deactivation procedure in case all bearers belonging to a PDN
// connection shall be released, then this IE shall be included on the
// S5/S8, S4/S11 and S2a/S2b interfaces" — and, on S5/S8, Cause
// "Reactivation requested" ("This IE may be sent by a PGW on S5/S8 during
// PGW initiated bearer deactivation procedures for the default bearer
// with values of "Reactivation requested" ..."), which the MME maps to
// NAS #39 / re-attach required (Table C.3) so the UE reconnects.
// Everything else is released locally, without PFCP (nothing is left on
// the UPF, and a request now would only be rejected).
//
// Sessions leave the session table before this returns; the Delete
// Bearer Requests and external releases run in the background.
func (h *Handler) ReleaseAllUPFSessionsLost(reason string) {
	gone := h.sessions.RemoveWhere(func(*session.Session) bool { return true })
	h.log.Error("PDN connections released: UPF sessions lost", "reason", reason, "sessions", len(gone))
	if len(gone) == 0 {
		return
	}
	conn := h.conn_()
	go func() {
		sem := make(chan struct{}, upfLossNotifyParallel)
		var wg sync.WaitGroup
		for _, s := range gone {
			wg.Add(1)
			sem <- struct{}{}
			go func() {
				defer func() { <-sem; wg.Done() }()
				defer panicguard.Recover(h.log, "UPF-loss release", "imsi", s.IMSI)
				if conn != nil && !h.sessions.HandedOver(s) {
					h.sendPDNRelease(conn, s, upfLossCause(s.AccessType))
				}
				h.releaseSessionLocal(s)
			}()
		}
		wg.Wait()
	}()
}

// upfLossCause is the Delete Bearer Request Cause for a UPF loss: Cause is
// allowed with "Reactivation requested" only on S5/S8 (Table 7.2.9.2-1,
// above); on S2a/S2b no row covers this case, so none is sent (0).
func upfLossCause(a session.AccessType) uint8 {
	if a == session.AccessTypeS5S8 {
		return ie.CauseReactivationRequested
	}
	return 0
}

// sendPDNRelease sends a Delete Bearer Request for sess's whole PDN
// connection (LBI = its default bearer) and logs the outcome; the caller
// releases the session whatever the peer answers.
func (h *Handler) sendPDNRelease(conn connSender, sess *session.Session, cause uint8) {
	peer := h.sessions.SGWControl(sess)
	raw, err := message.MarshalDeleteBearerRequestPDN(peer.TEID, conn.AllocSeq(), sess.DefaultEBI, cause)
	if err != nil {
		h.log.Error(sess.AccessType.String()+": failed to marshal Delete Bearer Request", "imsi", sess.IMSI, "error", err)
		return
	}
	respRaw, err := conn.Send(context.Background(), peerAddr(peer), raw)
	if err != nil {
		h.log.Warn(sess.AccessType.String()+": Delete Bearer Request unanswered — PDN connection released locally", "imsi", sess.IMSI, "error", err)
		return
	}
	respHdr, respIEs, err := message.Parse(respRaw)
	if err != nil {
		h.log.Warn(sess.AccessType.String()+": malformed Delete Bearer Response", "imsi", sess.IMSI, "error", err)
		return
	}
	resp, err := message.ParseDeleteBearerResponse(respHdr, respIEs)
	if err != nil {
		h.log.Warn(sess.AccessType.String()+": invalid Delete Bearer Response", "imsi", sess.IMSI, "error", err)
		return
	}
	if c, _ := resp.Cause.CauseValue(); c != ie.CauseRequestAccepted {
		h.log.Warn(sess.AccessType.String()+": Delete Bearer Request rejected — PDN connection released locally", "imsi", sess.IMSI, "cause", c)
	}
}
