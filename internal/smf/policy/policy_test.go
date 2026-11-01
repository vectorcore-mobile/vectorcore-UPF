package policy_test

import (
	"testing"

	"vectorcore-upf/internal/smf/policy"
)

func TestLookupQCI_Known(t *testing.T) {
	// TS 23.203 Rel-15 Table 6.1.7-A: QCI 1 = GBR, Priority 2, PDB 100ms,
	// PELR 10^-2 (Conversational Voice).
	c, ok := policy.LookupQCI(1)
	if !ok {
		t.Fatal("LookupQCI(1) not found")
	}
	if !c.GBR || c.PriorityLevel != 2 || c.PacketDelayBudgetMillis != 100 || c.PacketErrorLossRateExponent != -2 {
		t.Errorf("QCI 1 = %+v, want GBR=true Priority=2 PDB=100 PELR=-2", c)
	}
	// QCI 9 = Non-GBR, Priority 9, PDB 300ms, PELR 10^-6.
	c9, ok := policy.LookupQCI(9)
	if !ok {
		t.Fatal("LookupQCI(9) not found")
	}
	if c9.GBR || c9.PriorityLevel != 9 || c9.PacketDelayBudgetMillis != 300 || c9.PacketErrorLossRateExponent != -6 {
		t.Errorf("QCI 9 = %+v, want GBR=false Priority=9 PDB=300 PELR=-6", c9)
	}
}

func TestLookupQCI_Unknown(t *testing.T) {
	if _, ok := policy.LookupQCI(200); ok {
		t.Fatal("LookupQCI(200) found, want not-found (200 is not a 3GPP-defined QCI)")
	}
}

func TestDSCPForQCI(t *testing.T) {
	r := policy.Rule{DSCPByQCI: map[uint8]uint8{5: 46, 9: 0}}
	if d, ok := r.DSCPForQCI(5); !ok || d != 46 {
		t.Errorf("DSCPForQCI(5) = %d,%v, want 46,true", d, ok)
	}
	// QCI 9 configured to DSCP 0 must still report ok=true (0 is a valid
	// DSCP, distinct from "not configured").
	if d, ok := r.DSCPForQCI(9); !ok || d != 0 {
		t.Errorf("DSCPForQCI(9) = %d,%v, want 0,true", d, ok)
	}
	if _, ok := r.DSCPForQCI(1); ok {
		t.Error("DSCPForQCI(1) = ok=true, want false: QCI 1 was never configured, no default should apply (C16/C19)")
	}
}

// EffectiveMBR moved from Rule to AMBR itself when AMBR stopped being a
// standing/always-on Rule field and became FallbackPolicy-only content
// (see policy.AMBR's and policy.FallbackPolicy's doc comments) — these
// tests exercise the same behavior, just against the new home.
func TestEffectiveMBR_NeitherSet(t *testing.T) {
	a := policy.AMBR{}
	ul, dl, ok := a.EffectiveMBR(0, 0)
	if ok || ul != 0 || dl != 0 {
		t.Errorf("EffectiveMBR(0,0) = %d,%d,%v, want 0,0,false (unlimited)", ul, dl, ok)
	}
}

func TestEffectiveMBR_OnlyPeerSet(t *testing.T) {
	a := policy.AMBR{}
	ul, dl, ok := a.EffectiveMBR(5000, 8000)
	if !ok || ul != 5000 || dl != 8000 {
		t.Errorf("EffectiveMBR(5000,8000) = %d,%d,%v, want 5000,8000,true", ul, dl, ok)
	}
}

func TestEffectiveMBR_OnlyLocalSet(t *testing.T) {
	a := policy.AMBR{UL: 2000, DL: 4000}
	ul, dl, ok := a.EffectiveMBR(0, 0)
	if !ok || ul != 2000 || dl != 4000 {
		t.Errorf("EffectiveMBR(0,0) with local AMBR = %d,%d,%v, want 2000,4000,true", ul, dl, ok)
	}
}

// TestEffectiveMBR_StricterWins is the core TS 23.401 §4.7.3 behavior
// this project implements: local policy caps the peer-signaled value, it
// does not blindly replace it in either direction.
func TestEffectiveMBR_StricterWins(t *testing.T) {
	a := policy.AMBR{UL: 1000, DL: 10000}
	ul, dl, ok := a.EffectiveMBR(5000 /* peer UL, local stricter */, 2000 /* peer DL, peer stricter */)
	if !ok {
		t.Fatal("EffectiveMBR ok=false, want true")
	}
	if ul != 1000 {
		t.Errorf("UL = %d, want 1000 (local ceiling is stricter than peer's 5000)", ul)
	}
	if dl != 2000 {
		t.Errorf("DL = %d, want 2000 (peer's 2000 is stricter than local ceiling 10000)", dl)
	}
}
