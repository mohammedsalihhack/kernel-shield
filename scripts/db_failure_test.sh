#!/usr/bin/env bash
# KernelShield database-failure test v2 (needs >= 1.1.8). Run:   bash scripts/db_failure_test.sh
#
# Test A: agent starts while PostgreSQL is DOWN  -> runs memory-only (db=disabled), then restarts
#         itself once PostgreSQL returns and persists again (watcher).
# Test B: kernelshield-db.service (ensure-db)   -> starts a DOWN cluster by itself.
#
# It temporarily masks units with `systemctl mask --runtime` (gone after reboot) so systemd's
# normal dependencies cannot start the database for us. A cleanup trap ALWAYS unmasks, starts the
# cluster and restarts KernelShield, even on Ctrl-C.
# Timing notes: the agent prints [STATS] every 15 s, and a self-restart takes ~25 s, so the waits
# below are deliberately long.
set -uo pipefail

G=$'\033[32m'; R=$'\033[31m'; Y=$'\033[33m'; N=$'\033[0m'
say()  { printf '\n%s== %s ==%s\n' "$Y" "$*" "$N"; }
pass() { printf '%s PASS%s  %s\n' "$G" "$N" "$*"; PASS=$((PASS+1)); }
fail() { printf '%s FAIL%s  %s\n' "$R" "$N" "$*"; FAILN=$((FAILN+1)); }
PASS=0; FAILN=0

command -v pg_lsclusters >/dev/null 2>&1 || { echo "pg_lsclusters illa (Debian/Kali PostgreSQL venum)"; exit 1; }
sudo -v || exit 1

read -r VER NAME < <(pg_lsclusters --no-header | awk '$3 == 5432 {print $1, $2; exit}')
[ -n "${VER:-}" ] || { echo "Port 5432-la cluster kidaikkala"; exit 1; }
INST="postgresql@${VER}-${NAME}.service"
ALL="postgresql.service $INST kernelshield-db.service"
systemctl cat kernelshield-db.service >/dev/null 2>&1 || { echo "kernelshield-db.service illa -> kernelshield-update.sh run pannu"; exit 1; }
echo "cluster = $VER/$NAME   instance unit = $INST"

cleanup() {
  say "Cleanup (always runs): unmask, DB start, KernelShield start"
  # shellcheck disable=SC2086
  sudo systemctl unmask --runtime $ALL >/dev/null 2>&1
  sudo pg_ctlcluster "$VER" "$NAME" start >/dev/null 2>&1
  sudo systemctl start postgresql >/dev/null 2>&1
  sudo systemctl start kernelshield-db >/dev/null 2>&1
  sudo systemctl restart kernelshield >/dev/null 2>&1
  sleep 5
  pg_lsclusters | tail -n +2
  systemctl is-active kernelshield
}
trap cleanup EXIT

status_of()   { pg_lsclusters --no-header | awk -v v="$VER" -v n="$NAME" '$1==v && $2==n {print $4}'; }
jlog()        { sudo journalctl -u "$1" --since "$2" --no-pager 2>/dev/null; }
stats_since() { jlog kernelshield "$1" | grep '\[STATS\]'; }
stop_everything() {
  sudo systemctl stop kernelshield >/dev/null 2>&1
  sudo systemctl stop postgresql >/dev/null 2>&1
  sudo pg_ctlcluster "$VER" "$NAME" stop >/dev/null 2>&1
}

# ------------------------------------------------------------------ Test A
say "Test A: agent starts with PostgreSQL DOWN"
stop_everything
# shellcheck disable=SC2086
sudo systemctl mask --runtime $ALL >/dev/null 2>&1
[ "$(status_of)" = "down" ] && pass "cluster $VER/$NAME is down" || fail "cluster is '$(status_of)', expected down"
T0="$(date '+%Y-%m-%d %H:%M:%S')"
sudo systemctl start kernelshield

S=""
for _ in $(seq 1 12); do S="$(stats_since "$T0" | tail -n 1)"; [ -n "$S" ] && break; sleep 5; done   # up to 60 s
echo "   ${S:-<no STATS line>}"
case "$S" in
  *db=disabled*) pass "agent runs memory-only (db=disabled) while the database is down" ;;
  *"db("*)       fail "agent already has a database although the cluster is down" ;;
  *)             fail "no STATS line within 60 s (agent not running? see: journalctl -u kernelshield -n 30)" ;;
esac

say "PostgreSQL comes back -> watcher must restart the agent"
# shellcheck disable=SC2086
sudo systemctl unmask --runtime $ALL >/dev/null 2>&1
T1="$(date '+%Y-%m-%d %H:%M:%S')"
sudo pg_ctlcluster "$VER" "$NAME" start
GOT=0
for _ in $(seq 1 24); do   # up to 120 s (watcher polls every 30 s)
  jlog kernelshield "$T1" | grep -q 'available again' && { GOT=1; break; }
  sleep 5
done
[ "$GOT" -eq 1 ] && pass "agent logged 'PostgreSQL is available again'" || fail "no 'available again' message within 120 s"

OK=0
for _ in $(seq 1 24); do   # up to 120 s for the restarted agent to print a STATS line with db(...)
  stats_since "$T1" | grep -q 'db(' && { OK=1; break; }
  sleep 5
done
echo "   journal since PostgreSQL returned:"
jlog kernelshield "$T1" | grep -E 'available again|Started kernelshield|Stopped kernelshield|\[STATS\]' | tail -n 6 | sed 's/^/   /'
[ "$OK" -eq 1 ] && pass "after the self-restart the agent persists to the database (db(...) in STATS)" || fail "no STATS with db(...) within 120 s after PostgreSQL returned"

# ------------------------------------------------------------------ Test B
say "Test B: kernelshield-db.service must start a DOWN cluster"
stop_everything
# mask ONLY the wrapper: pg_ctlcluster redirects to the instance unit, which must stay usable
sudo systemctl mask --runtime postgresql.service >/dev/null 2>&1
[ "$(status_of)" = "down" ] && pass "cluster is down again" || fail "cluster is '$(status_of)', expected down"
T2="$(date '+%Y-%m-%d %H:%M:%S')"
sudo systemctl restart kernelshield-db
sleep 5
echo "   kernelshield-db journal:"
jlog kernelshield-db "$T2" | sed 's/^/   /'
if [ "$(status_of)" = "online" ]; then pass "ensure-db started the cluster"; else fail "cluster still '$(status_of)'"; systemctl status "$INST" --no-pager 2>&1 | head -8 | sed 's/^/   /'; fi

say "RESULT"
printf ' pass=%s  fail=%s\n' "$PASS" "$FAILN"
[ "$FAILN" -eq 0 ]
