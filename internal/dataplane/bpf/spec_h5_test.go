package bpf

import (
	"testing"

	"github.com/cilium/ebpf/asm"
)

// TestSpecExtensionWalkUsesBPFLoop (audit H-5): the uplink program walks
// GTP-U extension header chains with bpf_loop and the gtp_ext_step
// callback, so chain length is not capped by an unrolled loop. Audit C-4
// adds two more bpf_loop calls, the uplink and downlink allow-list walks
// (filter_step). Reads the compiled object only; needs no BPF privileges.
func TestSpecExtensionWalkUsesBPFLoop(t *testing.T) {
	spec, err := LoadXdpUpfGtpu()
	if err != nil {
		t.Fatalf("LoadXdpUpfGtpu: %v", err)
	}
	prog := spec.Programs["xdp_upf_gtpu_func"]
	if prog == nil {
		t.Fatal("program xdp_upf_gtpu_func missing")
	}
	var loops, callbackRefs, callbackLinked, filterRefs int
	for _, ins := range prog.Instructions {
		if ins.IsBuiltinCall() && asm.BuiltinFunc(ins.Constant) == asm.FnLoop {
			loops++
		}
		if ins.IsLoadOfFunctionPointer() && ins.Reference() == "gtp_ext_step" {
			callbackRefs++
		}
		if ins.Symbol() == "gtp_ext_step" {
			callbackLinked++
		}
		if ins.IsLoadOfFunctionPointer() && ins.Reference() == "filter_step" {
			filterRefs++
		}
	}
	if loops != 3 || callbackRefs != 1 || callbackLinked != 1 || filterRefs != 2 {
		t.Fatalf("bpf_loop calls=%d, gtp_ext_step references=%d, linked=%d, filter_step references=%d; want 3, 1, 1, 2", loops, callbackRefs, callbackLinked, filterRefs)
	}
}
