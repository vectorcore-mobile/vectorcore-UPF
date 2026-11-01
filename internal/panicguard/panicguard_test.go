package panicguard

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestRecover(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	before := Count()
	func() {
		defer Recover(log, "test work", "id", 7)
		panic("injected bug")
	}()
	if Count() != before+1 {
		t.Fatalf("Count = %d, want %d", Count(), before+1)
	}
	out := buf.String()
	if !strings.Contains(out, "test work abandoned") || !strings.Contains(out, "id=7") || !strings.Contains(out, "panicguard_test.go") {
		t.Fatalf("log %q lacks the work, attrs or stack", out)
	}

	func() { defer Recover(log, "quiet") }()
	if Count() != before+1 {
		t.Fatal("Recover counted a goroutine that did not panic")
	}

	Go(log, "background", func() { panic("boom") })
	deadline := time.Now().Add(time.Second)
	for Count() != before+2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if Count() != before+2 {
		t.Fatal("Go did not recover the panic")
	}
}
