package schema

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"time"
)

const CurrentSchemaVersion = "1.2"

const (
	EventTypeExec uint32 = 1
	EventTypeFork uint32 = 2
	EventTypeExit uint32 = 3
)

// RawProcEvent matches C struct ks_proc_event byte-for-byte (128 bytes).
type RawProcEvent struct {
	TimestampNs uint64
	PID         uint32
	PPID        uint32
	UID         uint32
	GID         uint32
	EventType   uint32
	ExitCode    int32
	Comm        [16]byte
	ParentComm  [16]byte
	ExeName     [64]byte
}

type SecurityEvent struct {
	SchemaVersion string            `json:"schema_version"`
	EventID       uint64            `json:"event_id"`
	Timestamp     time.Time         `json:"timestamp"`
	KernelTimeNs  uint64            `json:"kernel_time_ns"`
	HostID        string            `json:"host_id"`
	Module        string            `json:"module"`
	EventType     string            `json:"event_type"`
	PID           uint32            `json:"pid"`
	PPID          uint32            `json:"ppid"`
	UID           uint32            `json:"uid"`
	GID           uint32            `json:"gid"`
	ProcessName   string            `json:"process_name"`
	ParentName    string            `json:"parent_name"`
	Executable    string            `json:"executable,omitempty"`
	ExitCode      int32             `json:"exit_code,omitempty"`
	Severity      string            `json:"severity"`
	Attributes    map[string]string `json:"attributes,omitempty"`
}

type Alert struct {
	RuleID      string        `json:"rule_id"`
	RuleName    string        `json:"rule_name"`
	Severity    string        `json:"severity"`
	RiskScore   int           `json:"risk_score"`
	Description string        `json:"description"`
	Event       SecurityEvent `json:"event"`
}

func SeverityScore(sev string) int {
	switch sev {
	case "critical":
		return 95
	case "high":
		return 80
	case "medium":
		return 50
	default:
		return 25
	}
}

func EventTypeName(t uint32) string {
	switch t {
	case EventTypeExec:
		return "process_exec"
	case EventTypeFork:
		return "process_fork"
	case EventTypeExit:
		return "process_exit"
	default:
		return "process_unknown"
	}
}

func DecodeRawProcEvent(raw []byte) (RawProcEvent, error) {
	var ev RawProcEvent
	expected := binary.Size(ev)
	if len(raw) < expected {
		return ev, fmt.Errorf("short proc event: got %d bytes, want %d", len(raw), expected)
	}
	if err := binary.Read(bytes.NewReader(raw[:expected]), binary.LittleEndian, &ev); err != nil {
		return ev, err
	}
	return ev, nil
}

func CString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i != -1 {
		return string(b[:i])
	}
	return string(b)
}
