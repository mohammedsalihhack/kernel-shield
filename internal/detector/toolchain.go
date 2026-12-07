package detector

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/salih/kernel-shield/internal/schema"
)

// defaultProcExe resolves /proc/<pid>/exe to its base name ("" if unreadable).
func defaultProcExe(pid uint32) string {
	p, err := os.Readlink("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/exe")
	if err != nil {
		return ""
	}
	return filepath.Base(strings.TrimSuffix(p, " (deleted)"))
}

// labelFor returns `"thread" [exe=name]` when the kernel thread name differs from the executable.
func labelFor(exeOf func(uint32) string, ev schema.SecurityEvent) string {
	if exeOf != nil {
		if exe := exeOf(ev.PID); exe != "" && exe != ev.ProcessName {
			return fmt.Sprintf("%q [exe=%s]", ev.ProcessName, exe)
		}
	}
	return fmt.Sprintf("%q", ev.ProcessName)
}

// Developer toolchains legitimately write a binary into /tmp and execute it a moment later
// (`go test`, `go run`, `cc` + `ld`, `cargo`, `make` ...). Real droppers do the same, so the
// alert is NOT suppressed: it is downgraded to "low" when the parent is a build tool and the
// user is an ordinary (UID >= 1000) account. The parent name is a comm and can be spoofed by an
// attacker, which is why this lowers severity instead of ignoring the event.
var buildToolParents = map[string]bool{
	"go": true, "make": true, "gmake": true, "cmake": true, "ninja": true, "meson": true,
	"cargo": true, "rustc": true, "gcc": true, "g++": true, "cc": true, "c++": true,
	"clang": true, "clang++": true, "cc1": true, "cc1plus": true, "collect2": true, "ld": true,
	"as": true, "ar": true, "gradle": true, "mvn": true, "javac": true, "dotnet": true,
}

// bulkFileTools legitimately touch many files in one process (copying, extracting, deleting,
// VCS checkouts). FS-003/FS-004 stay visible for them but at "low".
var bulkFileTools = map[string]bool{
	"cp": true, "mv": true, "rm": true, "rsync": true, "tar": true, "unzip": true, "zip": true,
	"7z": true, "7za": true, "git": true, "make": true, "dpkg": true, "apt": true, "apt-get": true,
	"pip": true, "pip3": true, "npm": true, "yarn": true, "Thunar": true, "nautilus": true,
	"gvfsd-trash": true,
}

// IsBuildToolchain reports whether name is a well-known developer build tool.
func IsBuildToolchain(name string) bool { return buildToolParents[name] }

// IsBulkFileTool reports whether name is a well-known bulk file utility.
func IsBulkFileTool(name string) bool { return bulkFileTools[name] }
