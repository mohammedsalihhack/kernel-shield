package detector

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/salih/kernel-shield/internal/schema"
)

func TestSuspiciousPortAndShellAlert(t *testing.T) {
	det := NewNetDetector()
	ev := schema.SecurityEvent{
		Module:      "network",
		EventType:   "net_connect",
		PID:         4001,
		UID:         1000,
		ProcessName: "nc",
		Timestamp:   time.Now().UTC(),
		Attributes: map[string]string{
			"family":   "ipv4",
			"dst_ip":   "127.0.0.1",
			"dst_port": "4444",
		},
	}
	alerts := det.Evaluate(ev)
	if len(alerts) < 2 {
		t.Fatalf("expected both NET-001 and NET-002 alerts, got %+v", alerts)
	}
}

func conn(pid uint32, name string, ts time.Time, ip string, port int) schema.SecurityEvent {
	return schema.SecurityEvent{Module: "network", EventType: "net_connect", PID: pid, UID: 1000,
		ProcessName: name, Timestamp: ts,
		Attributes: map[string]string{"family": "ipv4", "dst_ip": ip, "dst_port": strconv.Itoa(port)}}
}

func burstSeverity(det *NetDetector, evs []schema.SecurityEvent) string {
	out := ""
	for _, ev := range evs {
		for _, a := range det.Evaluate(ev) {
			if a.RuleID == "NET-003" {
				out = a.Severity
			}
		}
	}
	return out
}

func TestPortScanPatternIsHigh(t *testing.T) {
	det := NewNetDetector()
	det.ProcExe = func(uint32) string { return "" }
	base := time.Now().UTC()
	var evs []schema.SecurityEvent
	for i := 0; i < 12; i++ {
		evs = append(evs, conn(4002, "scanner_test", base.Add(time.Duration(i)*100*time.Millisecond), "10.0.0.5", 20+i))
	}
	if got := burstSeverity(det, evs); got != "high" {
		t.Fatalf("12 different ports on one host = %q, want high", got)
	}
}

func TestNonWebPortBurstIsMedium(t *testing.T) {
	det := NewNetDetector()
	det.ProcExe = func(uint32) string { return "" }
	base := time.Now().UTC()
	var evs []schema.SecurityEvent
	for i := 0; i < 12; i++ {
		evs = append(evs, conn(4003, "beacon_test", base.Add(time.Duration(i)*100*time.Millisecond), fmt.Sprintf("10.0.1.%d", i+1), 9000))
	}
	if got := burstSeverity(det, evs); got != "medium" {
		t.Fatalf("12 hosts on non-web port = %q, want medium", got)
	}
}

// Regression: Firefox "Socket Thread" opening many HTTPS connections must not alert.
func TestBrowserHTTPSBurstDoesNotAlert(t *testing.T) {
	det := NewNetDetector()
	det.ProcExe = func(uint32) string { return "firefox-esr" }
	base := time.Now().UTC()
	var evs []schema.SecurityEvent
	for i := 0; i < 20; i++ {
		evs = append(evs, conn(2618, "Socket Thread", base.Add(time.Duration(i)*100*time.Millisecond), fmt.Sprintf("142.251.%d.7", i), 443))
	}
	if got := burstSeverity(det, evs); got != "" {
		t.Fatalf("browser HTTPS burst produced NET-003 %q, want none", got)
	}
}

func TestExtremeWebRateIsLow(t *testing.T) {
	det := NewNetDetector()
	det.ProcExe = func(uint32) string { return "" }
	base := time.Now().UTC()
	var evs []schema.SecurityEvent
	for i := 0; i < 70; i++ {
		evs = append(evs, conn(4004, "crawler", base.Add(time.Duration(i)*20*time.Millisecond), fmt.Sprintf("93.184.%d.%d", i/200, i%200), 443))
	}
	if got := burstSeverity(det, evs); got != "low" {
		t.Fatalf("70 web connections in 5s = %q, want low", got)
	}
}
