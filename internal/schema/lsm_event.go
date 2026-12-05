package schema

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

const (
	LSMHookFileOpen  uint32 = 1
	LSMHookBprmCheck uint32 = 2

	LSMActionObserved uint32 = 0
	LSMActionBlocked  uint32 = 1
)

// RawLSMEvent matches C struct ks_lsm_event byte-for-byte (112 bytes).
type RawLSMEvent struct {
	TimestampNs uint64
	PID         uint32
	UID         uint32
	HookType    uint32
	Action      uint32
	Ino         uint64
	Comm        [16]byte
	Target      [64]byte
}

func LSMHookName(h uint32) string {
	switch h {
	case LSMHookFileOpen:
		return "lsm_file_open"
	case LSMHookBprmCheck:
		return "lsm_bprm_check"
	default:
		return "lsm_unknown"
	}
}

func LSMActionName(a uint32) string {
	if a == LSMActionBlocked {
		return "blocked_eperm"
	}
	return "observed_allow"
}

func DecodeRawLSMEvent(raw []byte) (RawLSMEvent, error) {
	var ev RawLSMEvent
	expected := binary.Size(ev)
	if len(raw) < expected {
		return ev, fmt.Errorf("short lsm event: got %d bytes, want %d", len(raw), expected)
	}
	if err := binary.Read(bytes.NewReader(raw[:expected]), binary.LittleEndian, &ev); err != nil {
		return ev, err
	}
	return ev, nil
}
