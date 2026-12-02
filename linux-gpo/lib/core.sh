#!/usr/bin/env bash
# Core runtime: config, logging, locking, git/local pull, and mandatory OpenSSL+SHA256 verification.
# Compatible with RHEL 7.9 (Bash 4.2.46, OpenSSL 1.0.2k, Git 1.8.3.1) and RHEL 8.10 (Bash 4.4.20).

GPO_VERSION="0.2.0"

readonly GPO_EXIT_OK=0
readonly GPO_EXIT_ERR=1
readonly GPO_EXIT_DRIFT=2
readonly GPO_EXIT_VERIFY_FAIL=3
readonly GPO_EXIT_LOCKED=4

# Runtime defaults (overridable via agent.conf or CLI flags)
: "${GPO_CONFIG_FILE:=/etc/linux-gpo/agent.conf}"
: "${GPO_STATE_DIR:=/var/lib/linux-gpo}"
: "${GPO_LOG_FILE:=/var/log/linux-gpo/agent.log}"
: "${GPO_TARGET_ROOT:=/}"
: "${GPO_DRY_RUN:=0}"
: "${GPO_VERBOSE:=0}"
: "${GPO_QUIET:=0}"
: "${GPO_NO_FETCH:=0}"
: "${GPO_JITTER_MAX:=0}"
: "${GPO_SKIP_CHOWN:=0}"

# agent.conf defaults
SOURCE_TYPE="${SOURCE_TYPE:-local}"
SOURCE_URL="${SOURCE_URL:-}"
SOURCE_REF="${SOURCE_REF:-main}"
PUBLIC_KEY="${PUBLIC_KEY:-/etc/linux-gpo/repo-signing.pub}"
ALLOW_CACHED_ON_FETCH_FAILURE="${ALLOW_CACHED_ON_FETCH_FAILURE:-true}"
USE_SYSLOG="${USE_SYSLOG:-false}"

if ! declare -p ROLES >/dev/null 2>&1; then
    ROLES=(base)
fi

# Run counters & state
GPO_RUN_ID=""
GPO_LOCK_HELD=0
GPO_REPO_DIR=""
GPO_MANIFEST_SHA256=""
GPO_COUNT_OK=0
GPO_COUNT_CHANGED=0
GPO_COUNT_FAILED=0

gpo_log() {
    local level="$1"
    shift
    local msg="$*"

    case "$level" in
        DEBUG) [[ "$GPO_VERBOSE" -ne 1 ]] && return 0 ;;
        INFO|OK|CHANGED|WOULD_CHANGE) [[ "$GPO_QUIET" -eq 1 ]] && return 0 ;;
    esac

    local ts line
    ts="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
    line="[$ts] [$level] $msg"

    if [[ "$level" == "ERROR" || "$level" == "WARN" ]]; then
        printf '%s\n' "$line" >&2
    else
        printf '%s\n' "$line"
    fi

    if [[ -n "${GPO_LOG_FILE:-}" ]]; then
        local log_dir
        log_dir="$(dirname "$GPO_LOG_FILE")"
        if [[ -d "$log_dir" && -w "$log_dir" ]] || mkdir -p "$log_dir" 2>/dev/null; then
            printf '%s\n' "$line" >> "$GPO_LOG_FILE" 2>/dev/null || true
        fi
    fi

    if [[ "$USE_SYSLOG" == "true" ]] && command -v logger >/dev/null 2>&1; then
        logger -t linux-gpo -- "[$level] $msg" 2>/dev/null || true
    fi
}

gpo_ok() {
    GPO_COUNT_OK=$((GPO_COUNT_OK + 1))
    gpo_log "OK" "$*"
}

gpo_changed() {
    GPO_COUNT_CHANGED=$((GPO_COUNT_CHANGED + 1))
    if [[ "$GPO_DRY_RUN" -eq 1 ]]; then
        gpo_log "WOULD_CHANGE" "$*"
    else
        gpo_log "CHANGED" "$*"
    fi
}

gpo_fail() {
    GPO_COUNT_FAILED=$((GPO_COUNT_FAILED + 1))
    gpo_log "ERROR" "$*"
}

gpo_trim() {
    local s="$1"
    s="${s#"${s%%[![:space:]]*}"}"
    s="${s%"${s##*[![:space:]]}"}"
    printf '%s' "$s"
}

gpo_load_config() {
    local cfg="${1:-$GPO_CONFIG_FILE}"
    if [[ ! -f "$cfg" ]]; then
        gpo_log "ERROR" "Config file not found: $cfg"
        return "$GPO_EXIT_ERR"
    fi
    # shellcheck disable=SC1090
    source "$cfg"

    [[ -n "${STATE_DIR:-}" ]] && GPO_STATE_DIR="$STATE_DIR"
    [[ -n "${LOG_FILE:-}" ]]  && GPO_LOG_FILE="$LOG_FILE"

    if [[ "$GPO_TARGET_ROOT" != "/" ]]; then
        GPO_TARGET_ROOT="${GPO_TARGET_ROOT%/}"
        GPO_SKIP_CHOWN=1
    fi
    [[ "$(id -u)" -ne 0 ]] && GPO_SKIP_CHOWN=1
    return 0
}

gpo_target_path() {
    local abs="$1"
    if [[ "$abs" != /* ]]; then
        gpo_log "ERROR" "Expected absolute path, got: $abs"
        return 1
    fi
    if [[ "$GPO_TARGET_ROOT" == "/" ]]; then
        printf '%s' "$abs"
    else
        printf '%s%s' "$GPO_TARGET_ROOT" "$abs"
    fi
}

gpo_selinux_restorecon() {
    local target="$1"
    if [[ "$GPO_TARGET_ROOT" == "/" ]] && command -v restorecon >/dev/null 2>&1; then
        restorecon "$target" >/dev/null 2>&1 || true
    fi
}

gpo_apply_jitter() {
    local max="${GPO_JITTER_MAX:-0}"
    if [[ "$max" =~ ^[0-9]+$ && "$max" -gt 0 ]]; then
        local delay=$((RANDOM % (max + 1)))
        if [[ "$delay" -gt 0 ]]; then
            gpo_log "INFO" "Startup jitter: sleeping ${delay}s"
            sleep "$delay"
        fi
    fi
}

gpo_acquire_lock() {
    mkdir -p "$GPO_STATE_DIR/cache" "$GPO_STATE_DIR/scripts-ran"
    local lock_file="$GPO_STATE_DIR/linux-gpo.lock"
    exec 200>"$lock_file"
    if ! flock -n 200; then
        exec 200>&-
        gpo_log "ERROR" "Another linux-gpo run is already active ($lock_file)"
        return "$GPO_EXIT_LOCKED"
    fi
    GPO_LOCK_HELD=1
    return 0
}

gpo_release_lock() {
    if [[ "${GPO_LOCK_HELD:-0}" -eq 1 ]]; then
        flock -u 200 2>/dev/null || true
        exec 200>&- 2>/dev/null || true
        GPO_LOCK_HELD=0
    fi
}

# Reject absolute paths, backslashes, or '..' traversal
gpo_safe_relpath() {
    local rel="$1"
    [[ -n "$rel" ]] || return 1
    [[ "$rel" == /* || "$rel" == *\\* ]] && return 1
    [[ "$rel" == ".." || "$rel" == ../* || "$rel" == */.. || "$rel" == */../* ]] && return 1
    [[ "$rel" == "." || "$rel" == ./* || "$rel" == */./* ]] && return 1
    return 0
}

# Mandatory cryptographic verification: OpenSSL signature on MANIFEST.sha256 + full SHA256 check + strict unlisted-file check.
gpo_verify_repo() {
    local repo_dir="$1"
    local manifest="$repo_dir/MANIFEST.sha256"
    local sig="$repo_dir/MANIFEST.sha256.sig"

    if [[ ! -f "$manifest" ]]; then
        gpo_log "ERROR" "Missing MANIFEST.sha256 in $repo_dir"
        return "$GPO_EXIT_VERIFY_FAIL"
    fi
    if [[ ! -f "$sig" ]]; then
        gpo_log "ERROR" "Missing OpenSSL signature MANIFEST.sha256.sig in $repo_dir"
        return "$GPO_EXIT_VERIFY_FAIL"
    fi
    if [[ ! -r "$PUBLIC_KEY" ]]; then
        gpo_log "ERROR" "Trusted OpenSSL public key not readable: $PUBLIC_KEY"
        return "$GPO_EXIT_VERIFY_FAIL"
    fi

    local out
    if ! out="$(openssl dgst -sha256 -verify "$PUBLIC_KEY" -signature "$sig" "$manifest" 2>&1)"; then
        gpo_log "ERROR" "OpenSSL signature verification FAILED: $out"
        return "$GPO_EXIT_VERIFY_FAIL"
    fi

    local listed_tmp
    listed_tmp="$(mktemp)"

    local line rel rc=0
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ -z "$line" ]] && continue
        if [[ ! "$line" =~ ^([0-9a-fA-F]{64})[[:space:]][[:space:]](.+)$ ]]; then
            gpo_log "ERROR" "Malformed MANIFEST.sha256 entry: $line"
            rc="$GPO_EXIT_VERIFY_FAIL"
            break
        fi
        rel="${BASH_REMATCH[2]}"
        if ! gpo_safe_relpath "$rel"; then
            gpo_log "ERROR" "Unsafe path in MANIFEST.sha256: $rel"
            rc="$GPO_EXIT_VERIFY_FAIL"
            break
        fi
        if [[ ! -f "$repo_dir/$rel" ]]; then
            gpo_log "ERROR" "Manifest file missing: $rel"
            rc="$GPO_EXIT_VERIFY_FAIL"
            break
        fi
        printf '%s\n' "$rel" >> "$listed_tmp"
    done < "$manifest"

    if [[ "$rc" -ne 0 ]]; then
        rm -f "$listed_tmp"
        return "$rc"
    fi

    if ! out="$( (cd "$repo_dir" && sha256sum -c --quiet "MANIFEST.sha256") 2>&1 )"; then
        rm -f "$listed_tmp"
        gpo_log "ERROR" "SHA256 verification FAILED: $out"
        return "$GPO_EXIT_VERIFY_FAIL"
    fi

    # Reject any unsigned/unlisted file inside roles/, files/, scripts/, or services/
    local found rel_found
    while IFS= read -r found; do
        rel_found="${found#"$repo_dir"/}"
        case "$rel_found" in
            MANIFEST.sha256|MANIFEST.sha256.sig|.git|.git/*) continue ;;
        esac
        if ! grep -Fxq -- "$rel_found" "$listed_tmp"; then
            case "$rel_found" in
                roles/*|files/*|scripts/*|services/*)
                    rm -f "$listed_tmp"
                    gpo_log "ERROR" "Unlisted unsigned file detected: $rel_found"
                    return "$GPO_EXIT_VERIFY_FAIL"
                    ;;
            esac
        fi
    done < <(find "$repo_dir" -type f ! -path "$repo_dir/.git/*" | LC_ALL=C sort)

    rm -f "$listed_tmp"
    GPO_MANIFEST_SHA256="$(sha256sum "$manifest" | awk '{print $1}')"
    gpo_log "INFO" "Verified repository (manifest=${GPO_MANIFEST_SHA256:0:16}...)"
    return 0
}

# Pull from git or local/NFS path into staging, verify signature+hashes, and atomically swap cache/current.
gpo_sync_repo() {
    mkdir -p "$GPO_STATE_DIR/cache"
    local current="$GPO_STATE_DIR/cache/current"
    local previous="$GPO_STATE_DIR/cache/previous"

    if [[ "$GPO_NO_FETCH" -eq 1 ]]; then
        if [[ ! -d "$current" ]]; then
            gpo_log "ERROR" "--no-fetch specified, but no cached repo at $current"
            return "$GPO_EXIT_ERR"
        fi
        gpo_verify_repo "$current" || return "$GPO_EXIT_VERIFY_FAIL"
        GPO_REPO_DIR="$current"
        return 0
    fi

    if [[ -z "${SOURCE_URL:-}" ]]; then
        gpo_log "ERROR" "SOURCE_URL is not configured in $GPO_CONFIG_FILE"
        return "$GPO_EXIT_ERR"
    fi

    local staging="$GPO_STATE_DIR/staging.$$"
    rm -rf "$staging"
    mkdir -p "$staging"

    local fetch_rc=0
    case "$SOURCE_TYPE" in
        git)
            gpo_log "INFO" "Cloning $SOURCE_URL (branch: $SOURCE_REF)"
            if ! git clone --quiet --depth 1 --branch "$SOURCE_REF" "$SOURCE_URL" "$staging" 2>&1; then
                gpo_log "ERROR" "git clone failed for $SOURCE_URL"
                fetch_rc=1
            else
                rm -rf "$staging/.git"
            fi
            ;;
        local)
            local src="${SOURCE_URL#file://}"
            if [[ ! -d "$src" ]]; then
                gpo_log "ERROR" "Local/NFS source directory not found: $src"
                fetch_rc=1
            else
                gpo_log "INFO" "Syncing from local/NFS source: $src"
                local item rel
                while IFS= read -r item; do
                    rel="${item#./}"
                    if [[ -d "$src/$rel" ]]; then
                        mkdir -p "$staging/$rel"
                    elif [[ -f "$src/$rel" ]]; then
                        mkdir -p "$(dirname "$staging/$rel")"
                        cp -p "$src/$rel" "$staging/$rel"
                    fi
                done < <(cd "$src" && find . -mindepth 1 \( -path './.git' -o -path './.git/*' \) -prune -o -print)
            fi
            ;;
        *)
            rm -rf "$staging"
            gpo_log "ERROR" "Unsupported SOURCE_TYPE: $SOURCE_TYPE (expected git or local)"
            return "$GPO_EXIT_ERR"
            ;;
    esac

    if [[ "$fetch_rc" -ne 0 ]]; then
        rm -rf "$staging"
        if [[ "$ALLOW_CACHED_ON_FETCH_FAILURE" == "true" && -d "$current" ]]; then
            gpo_log "WARN" "Source unavailable; falling back to re-verified local cache"
            gpo_verify_repo "$current" || return "$GPO_EXIT_VERIFY_FAIL"
            GPO_REPO_DIR="$current"
            return 0
        fi
        return "$GPO_EXIT_ERR"
    fi

    if ! gpo_verify_repo "$staging"; then
        rm -rf "$staging"
        return "$GPO_EXIT_VERIFY_FAIL"
    fi

    if [[ -d "$current" ]]; then
        rm -rf "$previous"
        mv "$current" "$previous"
    fi
    mv "$staging" "$current"
    GPO_REPO_DIR="$current"
    return 0
}

gpo_write_state() {
    local status="$1" exit_code="$2" roles_csv="$3"
    local state_file="$GPO_STATE_DIR/last_run.state"
    local tmp="$state_file.tmp.$$"
    {
        printf 'RUN_ID=%s\n' "$GPO_RUN_ID"
        printf 'TIMESTAMP=%s\n' "$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
        printf 'MODE=%s\n' "$([[ "$GPO_DRY_RUN" -eq 1 ]] && printf 'check' || printf 'apply')"
        printf 'STATUS=%s\n' "$status"
        printf 'EXIT_CODE=%s\n' "$exit_code"
        printf 'MANIFEST_SHA256=%s\n' "${GPO_MANIFEST_SHA256:-none}"
        printf 'ROLES=%s\n' "$roles_csv"
        printf 'OK=%s\n' "$GPO_COUNT_OK"
        printf 'CHANGED=%s\n' "$GPO_COUNT_CHANGED"
        printf 'FAILED=%s\n' "$GPO_COUNT_FAILED"
    } > "$tmp"
    mv -f "$tmp" "$state_file"
}
