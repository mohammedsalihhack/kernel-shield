package notify

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/salih/kernel-shield/internal/schema"
)

type SessionTarget struct {
	Username string
	UID      string
	Display  string
}

type SendFunc func(ctx context.Context, target SessionTarget, urgency, title, body string) error

type Notifier struct {
	enabled      bool
	explicitUser string
	cooldown     time.Duration
	mu           sync.Mutex
	lastSent     map[string]time.Time
	discoverFunc func(explicitUser string) (SessionTarget, bool)
	sendFunc     SendFunc
}

func NewNotifier(enabled bool, explicitUser string) *Notifier {
	return &Notifier{
		enabled:      enabled,
		explicitUser: strings.TrimSpace(explicitUser),
		cooldown:     30 * time.Second,
		lastSent:     make(map[string]time.Time),
		discoverFunc: DiscoverDesktopSession,
		sendFunc:     sendViaDBusNotifySend,
	}
}

func DiscoverDesktopSession(explicitUser string) (SessionTarget, bool) {
	display := detectX11Display()

	if explicitUser != "" {
		u, err := user.Lookup(explicitUser)
		if err != nil {
			return SessionTarget{}, false
		}
		busPath := filepath.Join("/run/user", u.Uid, "bus")
		if _, err := os.Stat(busPath); err != nil {
			return SessionTarget{}, false
		}
		return SessionTarget{Username: u.Username, UID: u.Uid, Display: display}, true
	}

	entries, err := os.ReadDir("/run/user")
	if err != nil {
		return SessionTarget{}, false
	}

	var uids []int
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		uid, err := strconv.Atoi(e.Name())
		if err != nil || uid < 1000 {
			continue
		}
		if _, err := os.Stat(filepath.Join("/run/user", e.Name(), "bus")); err == nil {
			uids = append(uids, uid)
		}
	}
	if len(uids) == 0 {
		return SessionTarget{}, false
	}
	sort.Ints(uids)

	uidStr := strconv.Itoa(uids[0])
	u, err := user.LookupId(uidStr)
	if err != nil {
		return SessionTarget{}, false
	}
	return SessionTarget{Username: u.Username, UID: uidStr, Display: display}, true
}

func detectX11Display() string {
	matches, err := filepath.Glob("/tmp/.X11-unix/X*")
	if err == nil && len(matches) > 0 {
		sort.Strings(matches)
		num := strings.TrimPrefix(filepath.Base(matches[0]), "X")
		if num != "" {
			return ":" + num
		}
	}
	return ":0"
}

func sendViaDBusNotifySend(ctx context.Context, target SessionTarget, urgency, title, body string) error {
	busAddr := fmt.Sprintf("unix:path=/run/user/%s/bus", target.UID)
	iconName := "kernelshield"
	if _, err := os.Stat("/usr/share/icons/hicolor/scalable/apps/kernelshield.svg"); err != nil {
		iconName = "security-high"
	}

	var cmd *exec.Cmd
	if os.Geteuid() == 0 {
		cmd = exec.CommandContext(
			ctx,
			"runuser", "-u", target.Username, "--",
			"env",
			"DISPLAY="+target.Display,
			"DBUS_SESSION_BUS_ADDRESS="+busAddr,
			"notify-send",
			"-u", urgency,
			"-a", "KernelShield",
			"-i", iconName,
			"--",
			title,
			body,
		)
	} else {
		cmd = exec.CommandContext(
			ctx,
			"notify-send",
			"-u", urgency,
			"-a", "KernelShield",
			"-i", iconName,
			"--",
			title,
			body,
		)
	}
	return cmd.Run()
}

func (n *Notifier) shouldNotify(key string) bool {
	if !n.enabled {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()

	now := time.Now()
	if last, ok := n.lastSent[key]; ok && now.Sub(last) < n.cooldown {
		return false
	}
	n.lastSent[key] = now
	return true
}

// NotifyAlert only triggers desktop popups for critical kill-chain alerts or active LSM kernel blocks.
func (n *Notifier) NotifyAlert(a schema.Alert) {
	sev := strings.ToLower(strings.TrimSpace(a.Severity))
	if sev != "critical" && a.RuleID != "LSM-001" {
		return
	}
	if !n.shouldNotify("alert:" + a.RuleID) {
		return
	}

	title := fmt.Sprintf("KernelShield [%s] %s", strings.ToUpper(sev), a.RuleID)
	body := fmt.Sprintf("%s\n%s", a.RuleName, a.Description)
	n.dispatchAsync("critical", title, body)
}

func (n *Notifier) NotifyEnforcement(key, title, body string) {
	if !n.shouldNotify("enforce:" + key) {
		return
	}
	n.dispatchAsync("critical", title, body)
}

// sanitizeText makes attacker-influenced strings (process names, paths) safe for a popup:
// control characters removed, markup escaped, length bounded.
func sanitizeText(in string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range in {
		if n >= max {
			b.WriteString("…")
			break
		}
		switch {
		case r == '\n':
			b.WriteRune('\n')
		case r < 0x20 || r == 0x7f:
			continue
		case r == '<':
			b.WriteString("&lt;")
		case r == '>':
			b.WriteString("&gt;")
		case r == '&':
			b.WriteString("&amp;")
		default:
			b.WriteRune(r)
		}
		n++
	}
	return b.String()
}

func (n *Notifier) dispatchAsync(urgency, title, body string) {
	title, body = sanitizeText(title, 120), sanitizeText(body, 400)
	go func() {
		target, ok := n.discoverFunc(n.explicitUser)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = n.sendFunc(ctx, target, urgency, title, body)
	}()
}
