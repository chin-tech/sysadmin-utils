#!/usr/bin/env bash
# End-to-end test suite for linux-gpo against the fleshed-out examples/ repository.
# Compatible with RHEL 7.9 (Bash 4.2) and RHEL 8.10 (Bash 4.4).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
GPO_BIN="$PROJECT_ROOT/bin/linux-gpo"
PUBLISH_BIN="$PROJECT_ROOT/bin/linux-gpo-publish"

PASS_COUNT=0
FAIL_COUNT=0

TMP_BASE="$(mktemp -d)"
trap 'rm -rf "$TMP_BASE"' EXIT

pass() { PASS_COUNT=$((PASS_COUNT + 1)); printf '  [PASS] %s\n' "$1"; }
fail() { FAIL_COUNT=$((FAIL_COUNT + 1)); printf '  [FAIL] %s\n' "$1" >&2; }

assert_eq() {
    local actual="$1" expected="$2" label="$3"
    if [[ "$actual" == "$expected" ]]; then pass "$label"; else fail "$label (expected='$expected', actual='$actual')"; fi
}

assert_contains() {
    local file="$1" needle="$2" label="$3"
    if [[ -f "$file" ]] && grep -qF -- "$needle" "$file"; then pass "$label"; else fail "$label (missing '$needle' in '$file')"; fi
}

create_mocks() {
    local d="$1"
    mkdir -p "$d/state/pkg" "$d/state/systemctl" "$d/state/sysctl"

    cat > "$d/systemctl" <<EOF
#!/usr/bin/env bash
S="$d/state/systemctl"
cmd="\${1:-}"; svc="\${2:-}"
printf '%s %s\n' "\$cmd" "\$svc" >> "\$S/calls.log"
case "\$cmd" in
    daemon-reload) exit 0 ;;
    is-enabled) [[ -f "\$S/\$svc.en" ]] && cat "\$S/\$svc.en" || { printf 'disabled\n'; exit 1; } ;;
    is-active)  [[ -f "\$S/\$svc.ac" ]] && cat "\$S/\$svc.ac" || { printf 'inactive\n'; exit 3; } ;;
    enable)     printf 'enabled\n'  > "\$S/\$svc.en" ;;
    disable)    printf 'disabled\n' > "\$S/\$svc.en" ;;
    mask)       printf 'masked\n'   > "\$S/\$svc.en" ;;
    unmask)     printf 'disabled\n' > "\$S/\$svc.en" ;;
    start)      printf 'active\n'   > "\$S/\$svc.ac" ;;
    stop)       printf 'inactive\n' > "\$S/\$svc.ac" ;;
esac
EOF
    chmod +x "$d/systemctl"

    cat > "$d/sysctl" <<EOF
#!/usr/bin/env bash
S="$d/state/sysctl"
if [[ "\$1" == "-n" ]]; then
    [[ -f "\$S/\$2" ]] && cat "\$S/\$2" || printf '0\n'
elif [[ "\$1" == "-w" ]]; then
    kv="\$2"
    printf '%s\n' "\${kv#*=}" > "\$S/\${kv%%=*}"
fi
EOF
    chmod +x "$d/sysctl"

    cat > "$d/pkg-mock" <<EOF
#!/usr/bin/env bash
S="$d/state/pkg"
case "\$1" in
    is-installed) [[ -f "\$S/\$2" ]] ;;
    install)      touch "\$S/\$2" ;;
    remove)       rm -f "\$S/\$2" ;;
esac
EOF
    chmod +x "$d/pkg-mock"

    # Seed pre-existing drifted host state to verify removal, disabling, and masking
    touch "$d/state/pkg/fapolicyd" "$d/state/pkg/telnet"
    printf 'active\n'  > "$d/state/systemctl/bluetooth.ac"
    printf 'enabled\n' > "$d/state/systemctl/kdump.en"
    printf 'active\n'  > "$d/state/systemctl/kdump.ac"
}

printf '=== 1. Syntax & RHEL 7.9 (Bash 4.2 / systemd 219 / git 1.8.3) Static Audit ===\n'
syn_ok=1
for f in "$PROJECT_ROOT"/bin/* "$PROJECT_ROOT"/lib/*.sh "$PROJECT_ROOT"/scripts/*.sh "$PROJECT_ROOT"/examples/scripts/*; do
    bash -n "$f" || { fail "bash -n failed: $f"; syn_ok=0; }
done
[[ "$syn_ok" -eq 1 ]] && pass "All scripts (including examples/scripts/*) pass bash -n"

compat_ok=1
for pat in 'local -n ' 'declare -n ' 'declare -gA' 'declare -A' 'git -C ' 'exec \{'; do
    if grep -rnE "$pat" "$PROJECT_ROOT/bin" "$PROJECT_ROOT/lib" "$PROJECT_ROOT/scripts" >/dev/null 2>&1; then
        fail "Found RHEL 7.9-incompatible construct: $pat"
        compat_ok=0
    fi
done
if grep -rn 'RandomizedDelaySec' "$PROJECT_ROOT/systemd-service-files" "$PROJECT_ROOT/examples/services" >/dev/null 2>&1; then
    fail "Found systemd 229+ directive RandomizedDelaySec"
    compat_ok=0
fi
[[ "$compat_ok" -eq 1 ]] && pass "Zero Bash 4.3+, Git 1.8.5+, or systemd 229+ constructs found"

printf '\n=== 2. Mandatory OpenSSL + SHA256 Verification ===\n'
KEYS="$TMP_BASE/keys"
REPO="$TMP_BASE/repo"
cp -a "$PROJECT_ROOT/examples" "$REPO"

"$PUBLISH_BIN" init-keys "$KEYS" >/dev/null
"$PUBLISH_BIN" sign "$REPO" "$KEYS/repo-signing.key" >/dev/null
"$PUBLISH_BIN" verify "$REPO" "$KEYS/repo-signing.pub" >/dev/null \
    && pass "Signed examples/ repo verifies cleanly" \
    || fail "Signed examples/ repo failed verify"

T1="$TMP_BASE/t1"; cp -a "$REPO" "$T1"
printf 'evil yes\n' >> "$T1/roles/base/policy.packages"
rc=0; "$PUBLISH_BIN" verify "$T1" "$KEYS/repo-signing.pub" >/dev/null 2>&1 || rc=$?
assert_eq "$rc" "3" "Tampered policy.packages rejected (exit 3)"

T2="$TMP_BASE/t2"; cp -a "$REPO" "$T2"
printf 'echo pwned\n' > "$T2/scripts/evil-script"
rc=0; "$PUBLISH_BIN" verify "$T2" "$KEYS/repo-signing.pub" >/dev/null 2>&1 || rc=$?
assert_eq "$rc" "3" "Unlisted unsigned script rejected (exit 3)"

T3="$TMP_BASE/t3"; cp -a "$REPO" "$T3"
rm -f "$T3/MANIFEST.sha256.sig"
rc=0; "$PUBLISH_BIN" verify "$T3" "$KEYS/repo-signing.pub" >/dev/null 2>&1 || rc=$?
assert_eq "$rc" "3" "Missing OpenSSL signature rejected (exit 3)"

printf '\n=== 3. End-to-End Multi-Role (base + server + web) Check, Apply & Idempotency ===\n'
MOCKS="$TMP_BASE/mocks"
create_mocks "$MOCKS"
ROOT="$TMP_BASE/root"
STATE="$TMP_BASE/state"
mkdir -p "$ROOT/etc" "$STATE"

# Seed a legacy /etc/hosts.equiv to verify 'absent' removal in base/policy.file
printf '+\n' > "$ROOT/etc/hosts.equiv"

CONF="$TMP_BASE/agent.conf"
cat > "$CONF" <<EOF
SOURCE_TYPE="local"
SOURCE_URL="$REPO"
PUBLIC_KEY="$KEYS/repo-signing.pub"
ROLES=(base server web)
ALLOW_CACHED_ON_FETCH_FAILURE="true"
STATE_DIR="$STATE"
LOG_FILE="$STATE/agent.log"
USE_SYSLOG="false"
EOF

# Initial check -> exit 2, zero mutations
rc=0
GPO_SYSTEMCTL_BIN="$MOCKS/systemctl" \
GPO_SYSCTL_BIN="$MOCKS/sysctl" \
GPO_PKG_BACKEND="mock" \
GPO_PKG_MOCK_BIN="$MOCKS/pkg-mock" \
"$GPO_BIN" -c "$CONF" --root "$ROOT" check >/dev/null 2>&1 || rc=$?
assert_eq "$rc" "2" "Initial 'linux-gpo check' detects drift (exit 2)"
[[ ! -e "$ROOT/etc/sshd_config.d/base" && -f "$ROOT/etc/hosts.equiv" && ! -e "$ROOT/etc/laps/laps.conf" ]] \
    && pass "Dry-run check made zero filesystem or script changes" \
    || fail "Dry-run check unexpectedly modified host state"

# First apply -> exit 0
rc=0
GPO_SYSTEMCTL_BIN="$MOCKS/systemctl" \
GPO_SYSCTL_BIN="$MOCKS/sysctl" \
GPO_PKG_BACKEND="mock" \
GPO_PKG_MOCK_BIN="$MOCKS/pkg-mock" \
"$GPO_BIN" -c "$CONF" --root "$ROOT" apply >/dev/null 2>&1 || rc=$?
assert_eq "$rc" "0" "First 'linux-gpo apply' succeeded (exit 0)"

# policy.packages across base, server, web
for p in vim curl aide chrony tmux tcpdump nginx; do
    [[ -f "$MOCKS/state/pkg/$p" ]] || fail "Expected package installed: $p"
done
[[ ! -f "$MOCKS/state/pkg/fapolicyd" && ! -f "$MOCKS/state/pkg/telnet" ]] \
    && pass "policy.packages reconciled across base/server/web (7 installed, 2 removed)" \
    || fail "policy.packages removal mismatch"

# policy.file (dir, present, absent, modes)
assert_eq "$(stat -c '%a' "$ROOT/etc/sshd_config.d")" "755" "base dir /etc/sshd_config.d (755)"
assert_eq "$(stat -c '%a' "$ROOT/var/log/ops")" "750" "server dir /var/log/ops (750)"
assert_contains "$ROOT/etc/sshd_config.d/base" "PermitRootLogin no" "base deployed /etc/sshd_config.d/base"
assert_contains "$ROOT/etc/issue.net" "Authorized access only." "base deployed /etc/issue.net"
assert_eq "$(stat -c '%a' "$ROOT/etc/sudoers.d/90-wheel")" "440" "base deployed /etc/sudoers.d/90-wheel (440)"
assert_contains "$ROOT/etc/chrony.d/corp.conf" "ntp1.corp.internal" "base deployed /etc/chrony.d/corp.conf"
assert_contains "$ROOT/etc/nginx/conf.d/90-hardening.conf" "server_tokens off;" "web deployed /etc/nginx/conf.d/90-hardening.conf"
[[ ! -e "$ROOT/etc/hosts.equiv" ]] \
    && pass "base policy.file removed legacy /etc/hosts.equiv (absent)" \
    || fail "base policy.file did not remove /etc/hosts.equiv"

# policy.sysctl (STIG base + web tuning + last-role-wins override of kernel.kptr_restrict)
assert_contains "$ROOT/etc/sysctl.d/99-linux-gpo.conf" "kernel.kexec_load_disabled = 1" "base STIG sysctl persisted"
assert_contains "$ROOT/etc/sysctl.d/99-linux-gpo.conf" "kernel.core_pattern = |/bin/false" "base STIG core_pattern persisted"
assert_eq "$(cat "$MOCKS/state/sysctl/kernel.core_pattern")" "|/bin/false" "live kernel.core_pattern applied"
assert_contains "$ROOT/etc/sysctl.d/99-linux-gpo.conf" "net.core.somaxconn = 4096" "web sysctl net.core.somaxconn persisted"
assert_eq "$(cat "$MOCKS/state/sysctl/kernel.kptr_restrict")" "2" "web role overrode base kernel.kptr_restrict (1 -> 2)"

# policy.scripts (setup-laps + init-web-root)
assert_contains "$ROOT/etc/laps/laps.conf" "ROTATE_USER=localadmin" "setup-laps created /etc/laps/laps.conf"
assert_eq "$(stat -c '%a' "$ROOT/etc/laps/laps.conf")" "600" "setup-laps secured /etc/laps/laps.conf (0600)"
assert_eq "$(wc -l < "$STATE/setup-laps.runs" | tr -d '[:space:]')" "1" "setup-laps ran exactly once"
assert_contains "$ROOT/var/www/html/index.html" "Managed by linux-gpo" "init-web-root initialized /var/www/html/index.html"

# policy.services (present, absent, masked, custom timer, custom service-only)
assert_eq "$(cat "$MOCKS/state/systemctl/auditd.ac")" "active" "base started auditd"
assert_eq "$(cat "$MOCKS/state/systemctl/chronyd.ac")" "active" "base started chronyd"
assert_eq "$(cat "$MOCKS/state/systemctl/bluetooth.en")" "masked" "base masked bluetooth"
assert_eq "$(cat "$MOCKS/state/systemctl/bluetooth.ac")" "inactive" "base stopped bluetooth"
assert_eq "$(cat "$MOCKS/state/systemctl/kdump.en")" "disabled" "base disabled kdump (absent)"
assert_eq "$(cat "$MOCKS/state/systemctl/kdump.ac")" "inactive" "base stopped kdump (absent)"
assert_eq "$(cat "$MOCKS/state/systemctl/nginx.ac")" "active" "web started nginx"

# Custom service + timer (laps)
assert_contains "$ROOT/etc/systemd/system/laps-system.service" "ExecStart=/usr/local/sbin/laps-rotate" "copied real laps-system.service unit"
assert_contains "$ROOT/etc/systemd/system/laps-system.timer" "OnCalendar=daily" "copied real laps-system.timer unit"
assert_eq "$(cat "$MOCKS/state/systemctl/laps-system.timer.en")" "enabled" "laps enabled laps-system.timer"
assert_eq "$(cat "$MOCKS/state/systemctl/laps-system.timer.ac")" "active" "laps started laps-system.timer"
[[ ! -f "$MOCKS/state/systemctl/laps-system.service.en" ]] \
    && pass "laps activated .timer without directly enabling .service" \
    || fail "laps unexpectedly enabled .service directly"

# Custom service-only without timer (node-exporter)
assert_contains "$ROOT/etc/systemd/system/node-exporter.service" "node_exporter" "copied real node-exporter.service unit"
assert_eq "$(cat "$MOCKS/state/systemctl/node-exporter.service.en")" "enabled" "server enabled custom node-exporter.service"
assert_eq "$(cat "$MOCKS/state/systemctl/node-exporter.service.ac")" "active" "server started custom node-exporter.service"

# Second check -> 100% idempotent (exit 0) even with base/web sysctl override!
rc=0
GPO_SYSTEMCTL_BIN="$MOCKS/systemctl" \
GPO_SYSCTL_BIN="$MOCKS/sysctl" \
GPO_PKG_BACKEND="mock" \
GPO_PKG_MOCK_BIN="$MOCKS/pkg-mock" \
"$GPO_BIN" -c "$CONF" --root "$ROOT" check >/dev/null 2>&1 || rc=$?
assert_eq "$rc" "0" "Second 'linux-gpo check' is 100% idempotent with cross-role overrides (exit 0)"
assert_eq "$(wc -l < "$STATE/setup-laps.runs" | tr -d '[:space:]')" "1" "setup-laps did not re-run when unchanged"

# Modify setup-laps & re-sign -> must re-run once
printf '# v2 tweak\n' >> "$REPO/scripts/setup-laps"
"$PUBLISH_BIN" sign "$REPO" "$KEYS/repo-signing.key" >/dev/null
rc=0
GPO_SYSTEMCTL_BIN="$MOCKS/systemctl" \
GPO_SYSCTL_BIN="$MOCKS/sysctl" \
GPO_PKG_BACKEND="mock" \
GPO_PKG_MOCK_BIN="$MOCKS/pkg-mock" \
"$GPO_BIN" -c "$CONF" --root "$ROOT" apply >/dev/null 2>&1 || rc=$?
assert_eq "$rc" "0" "Re-apply after setup-laps edit succeeded"
assert_eq "$(wc -l < "$STATE/setup-laps.runs" | tr -d '[:space:]')" "2" "setup-laps re-ran after its SHA256 changed"

printf '\n=== 4. Git Backend & Offline Cache Fallback ===\n'
GIT_ORIGIN="$TMP_BASE/origin.git"
GIT_WORK="$TMP_BASE/work"
git init --quiet --bare "$GIT_ORIGIN"
git clone --quiet "$GIT_ORIGIN" "$GIT_WORK"
cp -a "$REPO"/. "$GIT_WORK/"
(
    cd "$GIT_WORK"
    git config user.email "test@example.com"
    git config user.name "Test"
    git add -A
    git commit --quiet -m "Signed policy repo"
)
BRANCH="$(cd "$GIT_WORK" && git rev-parse --abbrev-ref HEAD)"
(cd "$GIT_WORK" && git push --quiet origin "$BRANCH")

GIT_STATE="$TMP_BASE/git-state"
GIT_CONF="$TMP_BASE/git.conf"
cat > "$GIT_CONF" <<EOF
SOURCE_TYPE="git"
SOURCE_URL="$GIT_ORIGIN"
SOURCE_REF="$BRANCH"
PUBLIC_KEY="$KEYS/repo-signing.pub"
ROLES=(base server web)
ALLOW_CACHED_ON_FETCH_FAILURE="true"
STATE_DIR="$GIT_STATE"
LOG_FILE="$GIT_STATE/agent.log"
EOF

"$GPO_BIN" -c "$GIT_CONF" sync >/dev/null 2>&1 \
    && pass "Git backend cloned and verified signed repository" \
    || fail "Git backend sync failed"

rm -rf "$GIT_ORIGIN"
rc=0
GPO_SYSTEMCTL_BIN="$MOCKS/systemctl" \
GPO_SYSCTL_BIN="$MOCKS/sysctl" \
GPO_PKG_BACKEND="mock" \
GPO_PKG_MOCK_BIN="$MOCKS/pkg-mock" \
"$GPO_BIN" -c "$GIT_CONF" --root "$TMP_BASE/git-root" apply >/dev/null 2>&1 || rc=$?
assert_eq "$rc" "0" "Offline cache fallback succeeded after upstream removal"

printf '\n=== 5. Lock Contention & Status CLI ===\n'
(
    exec 9>"$STATE/linux-gpo.lock"
    flock -x 9
    rc=0
    "$GPO_BIN" -c "$CONF" --no-fetch check >/dev/null 2>&1 || rc=$?
    exit "$rc"
) && lock_rc=0 || lock_rc=$?
assert_eq "$lock_rc" "4" "Concurrent run exits 4 (GPO_EXIT_LOCKED)"

status_out="$("$GPO_BIN" -c "$CONF" status)"
printf '%s\n' "$status_out" | grep -q '^ROLES=base,server,web$' \
    && pass "'linux-gpo status' reports applied roles (base,server,web)" \
    || fail "'linux-gpo status' unexpected output"

printf '\n========================================\n'
printf 'Tests Passed: %d | Failed: %d\n' "$PASS_COUNT" "$FAIL_COUNT"
printf '========================================\n'
[[ "$FAIL_COUNT" -eq 0 ]]
