#!/usr/bin/env bash
# Install linux-gpo on RHEL 7.9 or RHEL 8.10.
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
    printf 'ERROR: install.sh must be run as root\n' >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

install -d -m 0755 \
    /usr/local/sbin \
    /usr/local/lib/linux-gpo \
    /etc/linux-gpo \
    /var/lib/linux-gpo/cache \
    /var/lib/linux-gpo/scripts-ran \
    /var/log/linux-gpo

install -m 0755 "$REPO_ROOT/bin/linux-gpo"         /usr/local/sbin/linux-gpo
install -m 0755 "$REPO_ROOT/bin/linux-gpo-publish" /usr/local/sbin/linux-gpo-publish
install -m 0644 "$REPO_ROOT/lib/core.sh"           /usr/local/lib/linux-gpo/core.sh
install -m 0644 "$REPO_ROOT/lib/apply.sh"          /usr/local/lib/linux-gpo/apply.sh

if [[ ! -f /etc/linux-gpo/agent.conf ]]; then
    install -m 0640 "$REPO_ROOT/config/agent.conf.example" /etc/linux-gpo/agent.conf
fi

if [[ -d /etc/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
    install -m 0644 "$REPO_ROOT/systemd-service-files/linux-gpo.service" /etc/systemd/system/linux-gpo.service
    install -m 0644 "$REPO_ROOT/systemd-service-files/linux-gpo.timer"   /etc/systemd/system/linux-gpo.timer
    systemctl daemon-reload
fi

printf 'Installed linux-gpo.\n'
printf 'Next steps:\n'
printf '  1. Copy your public key to /etc/linux-gpo/repo-signing.pub\n'
printf '  2. Edit /etc/linux-gpo/agent.conf\n'
printf '  3. Test:   linux-gpo check\n'
printf '  4. Enable: systemctl enable --now linux-gpo.timer\n'
