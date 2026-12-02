# `linux-gpo`

Minimal, pure-Bash (4.2+) Group Policy Object agent for **RHEL 7.9** and **RHEL 8.10**.

- Pulls policy repos from **local/NFS** or **Git**
- Enforces **mandatory OpenSSL + SHA256 manifest verification** before anything runs
- Uses flat, whitespace-delimited `policy.*` tables parsed with plain `read`
- Shared `files/`, `scripts/`, `services/` storage at the repo root, with role folders under `roles/<role>/`

---

## Repository Layout

```text
policy-repo/
├── MANIFEST.sha256
├── MANIFEST.sha256.sig
├── files/                     # Payloads referenced by policy.file
│   └── sshd-base
├── scripts/                   # Run-once scripts referenced by policy.scripts
│   └── setup-laps
├── services/                  # Custom systemd unit directories referenced by policy.services
│   └── laps/
│       ├── laps-system.service
│       └── laps-system.timer
└── roles/
    └── base/
        ├── policy.packages
        ├── policy.file
        ├── policy.sysctl
        ├── policy.scripts
        └── policy.services
```

Within each role, policies apply in this order:
`policy.packages` → `policy.file` → `policy.sysctl` → `policy.scripts` → `policy.services`.

---

## Policy File Formats

All files ignore blank lines and `#` comments.

### `policy.packages`
```text
# Name      State (yes/no)
vim         yes
fapolicyd   no
```

### `policy.file`
```text
# type  path                    state    source (under files/)  perm  owner
file    /etc/sshd_config.d/base present  sshd-base              644   root:root
```
Also supports `dir` and `absent`.

### `policy.sysctl`
```text
# Standard sysctl.conf format (persisted to /etc/sysctl.d/99-linux-gpo.conf + applied live)
kernel.kexec_load_disabled = 1
kernel.core_pattern = |/bin/false
```

### `policy.scripts`
```text
# Script name (under scripts/); runs once and re-runs only if the script's SHA256 changes
setup-laps
```

### `policy.services`
```text
# Name       State(present/absent/masked)  Custom(1/0)  Source(under services/)
auditd       present
bluetooth    masked
laps         present                       1            laps
```
When `Custom` is `1`, all files in `services/<Source>/` are copied to `/etc/systemd/system/` (`daemon-reload` runs on change). For `present`, `.timer` units are enabled/started if present (otherwise `.service` units).

---

## Usage

### Sign & Publish a Policy Repo

```bash
# Generate ECDSA P-256 signing keypair (RHEL 7.9 OpenSSL 1.0.2k+ compatible)
./bin/linux-gpo-publish init-keys ./keys

# Build MANIFEST.sha256 and MANIFEST.sha256.sig
./bin/linux-gpo-publish sign ./examples ./keys/repo-signing.key

# Verify locally
./bin/linux-gpo-publish verify ./examples ./keys/repo-signing.pub
```

### Install & Run on RHEL 7.9 / 8.10

```bash
sudo ./scripts/install.sh
sudo install -m 0644 ./keys/repo-signing.pub /etc/linux-gpo/repo-signing.pub
sudo $EDITOR /etc/linux-gpo/agent.conf

sudo linux-gpo check          # Dry-run (exit 0 compliant, exit 2 drift)
sudo linux-gpo apply          # Enforce policies
sudo linux-gpo status         # Last run summary
sudo systemctl enable --now linux-gpo.timer
```

---

## Testing

```bash
./tests/run_tests.sh
```
