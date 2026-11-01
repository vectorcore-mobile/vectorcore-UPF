package dataplane

import (
	"context"
	"errors"
	"time"

	"vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/smf/pfcpclient"
)

// Audit M-8: a PFCP session's CP SEID is freed only once the UPF no longer
// has the session. TS 29.244 Rel-15 §5.6.2: "The PFCP endpoint locally
// assigns the SEID value the peer PFCP side has to use when transmitting
// message" — the UPF sends this session's Session Report Requests to it,
// so reusing it while the UPF still holds the session would hand a late
// usage report to an unrelated session. A deletion the UPF did not
// confirm is retried (RunPendingDeletions) until it is, or until the
// association changes (the UPF then deleted the old association's
// sessions itself: TS 29.244 Table 7.4.4.1-1 NOTE, TS 23.007 §19A). See
// docs/compliance/m9-m17-m7-m8-stability-fixes.md.

// pendingDeletion is a PFCP Session Deletion still to be confirmed.
type pendingDeletion struct {
	upSEID, cpSEID uint64
	epoch          uint64
}

// deletionDone reports whether a Session Deletion outcome means the UPF no
// longer has the session: accepted (§6.3.4.2 "with cause success"),
// "Session context not found" (65, §6.3.4.3: the F-SEID "is unknown"), or
// "No established PFCP Association" (72: the UPF holds no session of
// this SMF).
func deletionDone(err error) bool {
	if err == nil {
		return true
	}
	var rej *pfcpclient.RejectedError
	return errors.As(err, &rej) && (rej.Cause == ie.CauseSessionContextNotFound || rej.Cause == ie.CauseNoEstablishedAssociation)
}

// deleteSession deletes a PFCP session and frees its CP SEID once the UPF
// confirms it, or queues the deletion for RunPendingDeletions.
func (p *PFCPProvisioner) deleteSession(ctx context.Context, upSEID, cpSEID uint64) ([]*ie.IE, error) {
	epoch := p.client.Epoch()
	reports, err := p.client.DeleteSession(ctx, upSEID)
	if deletionDone(err) {
		p.cpSEIDs.Free(cpSEID)
		return reports, err
	}
	p.pendingMu.Lock()
	p.pending = append(p.pending, pendingDeletion{upSEID: upSEID, cpSEID: cpSEID, epoch: epoch})
	p.pendingMu.Unlock()
	return nil, err
}

// RunPendingDeletions retries unconfirmed PFCP Session Deletions every
// interval until ctx is cancelled.
func (p *PFCPProvisioner) RunPendingDeletions(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.RetryPendingDeletions(ctx)
		}
	}
}

// RetryPendingDeletions makes one pass over the unconfirmed deletions.
func (p *PFCPProvisioner) RetryPendingDeletions(ctx context.Context) {
	p.pendingMu.Lock()
	work := p.pending
	p.pending = nil
	p.pendingMu.Unlock()
	var keep []pendingDeletion
	for _, d := range work {
		switch {
		case p.client.Epoch() != d.epoch:
			// The association changed since: the UPF no longer has it.
			p.cpSEIDs.Free(d.cpSEID)
		case !p.client.Associated():
			keep = append(keep, d)
		default:
			if _, err := p.client.DeleteSession(ctx, d.upSEID); deletionDone(err) {
				p.cpSEIDs.Free(d.cpSEID)
			} else {
				keep = append(keep, d)
			}
		}
	}
	p.pendingMu.Lock()
	p.pending = append(p.pending, keep...)
	p.pendingMu.Unlock()
}

// PendingDeletions returns how many PFCP Session Deletions are not yet
// confirmed (tests and OAM).
func (p *PFCPProvisioner) PendingDeletions() int {
	p.pendingMu.Lock()
	defer p.pendingMu.Unlock()
	return len(p.pending)
}

// Forget implements Provisioner.Forget: the UPF's sessions are already
// gone (audit H-1's UPF loss), so the CP SEID is free.
func (p *PFCPProvisioner) Forget(prov Provisioned) {
	p.cpSEIDs.Free(prov.CPSEID)
}

// CPSEIDsInUse returns how many CP SEIDs are allocated (tests and OAM).
func (p *PFCPProvisioner) CPSEIDsInUse() int { return p.cpSEIDs.Len() }

// Forget is a no-op for the stub, which allocates no CP SEID of its own.
func (s *StubProvisioner) Forget(Provisioned) {
	s.mu.Lock()
	s.forgets++
	s.mu.Unlock()
}

// Forgets returns how many times Forget was called.
func (s *StubProvisioner) Forgets() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.forgets
}
