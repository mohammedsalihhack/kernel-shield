package notify

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/salih/kernel-shield/internal/schema"
)

func TestNotifierSeverityFilterAndCooldown(t *testing.T) {
	n := NewNotifier(true, "kali")
	n.cooldown = 10 * time.Second

	var sentCount atomic.Int32
	n.discoverFunc = func(string) (SessionTarget, bool) {
		return SessionTarget{Username: "kali", UID: "1000", Display: ":0"}, true
	}
	n.sendFunc = func(_ context.Context, _ SessionTarget, _, _, _ string) error {
		sentCount.Add(1)
		return nil
	}

	// Medium severity must not trigger popup
	n.NotifyAlert(schema.Alert{RuleID: "LSM-002", Severity: "medium", RuleName: "Observe"})
	time.Sleep(30 * time.Millisecond)
	if sentCount.Load() != 0 {
		t.Fatalf("expected 0 popups for medium severity, got %d", sentCount.Load())
	}

	// Critical severity triggers 1 popup; duplicate within cooldown is throttled
	n.NotifyAlert(schema.Alert{RuleID: "CORR-003", Severity: "critical", RuleName: "Ransomware"})
	n.NotifyAlert(schema.Alert{RuleID: "CORR-003", Severity: "critical", RuleName: "Ransomware"})
	time.Sleep(50 * time.Millisecond)
	if sentCount.Load() != 1 {
		t.Fatalf("expected exactly 1 popup due to cooldown, got %d", sentCount.Load())
	}
}

func TestSanitizeTextNeutralisesMarkupAndControlChars(t *testing.T) {
	got := sanitizeText("<a href=\"http://evil\">x</a>\x1b[31m&\x00-rf", 100)
	for _, bad := range []string{"<", ">", "\x1b", "\x00"} {
		if strings.Contains(got, bad) {
			t.Fatalf("sanitized text still contains %q: %q", bad, got)
		}
	}
	if long := sanitizeText(strings.Repeat("a", 1000), 50); len([]rune(long)) > 52 {
		t.Fatalf("not truncated: %d runes", len([]rune(long)))
	}
}
