#!/usr/bin/env bash
# Policy appliers for the 5 flat columnar policy files:
#   policy.packages, policy.file, policy.sysctl, policy.scripts, policy.services
# Compatible with RHEL 7.9 (Bash 4.2, yum, systemd 219) and RHEL 8.10 (Bash 4.4, dnf, systemd 239).

: "${GPO_SYSTEMCTL_BIN:=systemctl}"
: "${GPO_SYSCTL_BIN:=sysctl}"
: "${GPO_SYSCTL_FILE:=/etc/sysctl.d/99-linux-gpo.conf}"
: "${GPO_PKG_BACKEND:=}"
: "${GPO_PKG_MOCK_BIN:=}"

_gpo_norm_mode() {
    local m="$1"
    m="${m#"${m%%[!0]*}"}"
    [[ -z "$m" ]] && m="0"
    printf '%s' "$m"
}

_gpo_detect_pkg_mgr() {
    if [[ -n "$GPO_PKG_BACKEND" ]]; then
        printf '%s' "$GPO_PKG_BACKEND"
    elif [[ -n "$GPO_PKG_MOCK_BIN" ]]; then
        printf 'mock'
    elif command -v dnf >/dev/null 2>&1; then
        printf 'dnf'
    elif command -v yum >/dev/null 2>&1; then
        printf 'yum'
    else
        printf 'unknown'
    fi
}

# 1. policy.packages
# Format: <name> <yes|no>
apply_policy_packages() {
    local role="$1"
    local pfile="$2"
    [[ -f "$pfile" ]] || return 0

    local backend
    backend="$(_gpo_detect_pkg_mgr)"
    if [[ "$backend" == "unknown" ]]; then
        gpo_fail "[$role/packages] neither dnf nor yum found"
        return 1
    fi

    local line pkg state
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="$(gpo_trim "${line%%#*}")"
        [[ -z "$line" ]] && continue
        read -r pkg state _ <<< "$line"

        local installed=0
        case "$backend" in
            mock)    "$GPO_PKG_MOCK_BIN" is-installed "$pkg" >/dev/null 2>&1 && installed=1 ;;
            dnf|yum) rpm -q "$pkg" >/dev/null 2>&1 && installed=1 ;;
        esac

        case "$state" in
            yes|present)
                if [[ "$installed" -eq 1 ]]; then
                    gpo_ok "[$role/packages] $pkg installed"
                elif [[ "$GPO_DRY_RUN" -eq 1 ]]; then
                    gpo_changed "[$role/packages] install $pkg ($backend)"
                else
                    local rc=0
                    case "$backend" in
                        mock) "$GPO_PKG_MOCK_BIN" install "$pkg" >/dev/null 2>&1 || rc=$? ;;
                        dnf)  dnf install -y -q "$pkg" >/dev/null 2>&1 || rc=$? ;;
                        yum)  yum install -y -q "$pkg" >/dev/null 2>&1 || rc=$? ;;
                    esac
                    if [[ "$rc" -eq 0 ]]; then
                        gpo_changed "[$role/packages] installed $pkg ($backend)"
                    else
                        gpo_fail "[$role/packages] failed to install $pkg"
                    fi
                fi
                ;;
            no|absent)
                if [[ "$installed" -eq 0 ]]; then
                    gpo_ok "[$role/packages] $pkg absent"
                elif [[ "$GPO_DRY_RUN" -eq 1 ]]; then
                    gpo_changed "[$role/packages] remove $pkg ($backend)"
                else
                    local rc=0
                    case "$backend" in
                        mock) "$GPO_PKG_MOCK_BIN" remove "$pkg" >/dev/null 2>&1 || rc=$? ;;
                        dnf)  dnf remove -y -q "$pkg" >/dev/null 2>&1 || rc=$? ;;
                        yum)  yum remove -y -q "$pkg" >/dev/null 2>&1 || rc=$? ;;
                    esac
                    if [[ "$rc" -eq 0 ]]; then
                        gpo_changed "[$role/packages] removed $pkg ($backend)"
                    else
                        gpo_fail "[$role/packages] failed to remove $pkg"
                    fi
                fi
                ;;
            *)
                gpo_fail "[$role/packages] invalid state '$state' for $pkg (expected yes/no)"
                ;;
        esac
    done < "$pfile"
}

# 2. policy.file
# Format: <file|dir> <dest_path> <present|absent> [source_in_files_dir] [perm] [owner]
apply_policy_files() {
    local role="$1"
    local pfile="$2"
    [[ -f "$pfile" ]] || return 0

    local line kind dest state src perm owner
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="$(gpo_trim "${line%%#*}")"
        [[ -z "$line" ]] && continue
        kind="" dest="" state="" src="" perm="" owner=""
        read -r kind dest state src perm owner _ <<< "$line"

        local target
        target="$(gpo_target_path "$dest")" || { gpo_fail "[$role/file] invalid path: $dest"; continue; }

        if [[ "$state" == "absent" ]]; then
            if [[ ! -e "$target" && ! -L "$target" ]]; then
                gpo_ok "[$role/file] $dest absent"
            elif [[ "$GPO_DRY_RUN" -eq 1 ]]; then
                gpo_changed "[$role/file] remove $dest"
            else
                rm -rf "$target"
                gpo_changed "[$role/file] removed $dest"
            fi
            continue
        fi

        if [[ "$state" != "present" ]]; then
            gpo_fail "[$role/file] invalid state '$state' for $dest"
            continue
        fi

        if [[ "$kind" == "dir" ]]; then
            # For dir: allow either "dir /path present 755 root:root" or "dir /path present - 755 root:root"
            local d_perm="${perm:-0755}" d_owner="${owner:-root:root}"
            if [[ "$src" =~ ^[0-7]{3,4}$ ]]; then
                d_perm="$src"
                d_owner="${perm:-root:root}"
            fi
            local norm_m
            norm_m="$(_gpo_norm_mode "$d_perm")"
            local dirty=0
            if [[ ! -d "$target" ]]; then
                dirty=1
            else
                [[ "$(_gpo_norm_mode "$(stat -c '%a' "$target")")" != "$norm_m" ]] && dirty=1
                if [[ "$GPO_SKIP_CHOWN" -ne 1 && -n "$d_owner" ]]; then
                    [[ "$(stat -c '%U:%G' "$target")" != "$d_owner" ]] && dirty=1
                fi
            fi
            if [[ "$dirty" -eq 0 ]]; then
                gpo_ok "[$role/file] dir $dest"
            elif [[ "$GPO_DRY_RUN" -eq 1 ]]; then
                gpo_changed "[$role/file] update dir $dest ($d_perm $d_owner)"
            else
                mkdir -p "$target"
                chmod "$d_perm" "$target"
                [[ "$GPO_SKIP_CHOWN" -ne 1 && -n "$d_owner" ]] && chown "$d_owner" "$target"
                gpo_selinux_restorecon "$target"
                gpo_changed "[$role/file] updated dir $dest"
            fi
            continue
        fi

        if [[ "$kind" != "file" ]]; then
            gpo_fail "[$role/file] unknown type '$kind' for $dest (expected file or dir)"
            continue
        fi

        if ! gpo_safe_relpath "$src"; then
            gpo_fail "[$role/file] unsafe source path '$src' for $dest"
            continue
        fi

        local repo_src="$GPO_REPO_DIR/files/$src"
        if [[ ! -f "$repo_src" ]]; then
            gpo_fail "[$role/file] missing source files/$src for $dest"
            continue
        fi

        perm="${perm:-644}"
        owner="${owner:-root:root}"
        local norm_mode
        norm_mode="$(_gpo_norm_mode "$perm")"

        local need_copy=0 need_meta=0
        if [[ ! -f "$target" ]]; then
            need_copy=1
        else
            cmp -s "$repo_src" "$target" || need_copy=1
            [[ "$(_gpo_norm_mode "$(stat -c '%a' "$target")")" != "$norm_mode" ]] && need_meta=1
            if [[ "$GPO_SKIP_CHOWN" -ne 1 && -n "$owner" ]]; then
                [[ "$(stat -c '%U:%G' "$target")" != "$owner" ]] && need_meta=1
            fi
        fi

        if [[ "$need_copy" -eq 0 && "$need_meta" -eq 0 ]]; then
            gpo_ok "[$role/file] $dest"
            continue
        fi
        if [[ "$GPO_DRY_RUN" -eq 1 ]]; then
            gpo_changed "[$role/file] update $dest from files/$src ($perm $owner)"
            continue
        fi

        mkdir -p "$(dirname "$target")"
        if [[ "$need_copy" -eq 1 ]]; then
            local tmp="$target.gpo.tmp.$$"
            cp "$repo_src" "$tmp"
            chmod "$perm" "$tmp"
            [[ "$GPO_SKIP_CHOWN" -ne 1 && -n "$owner" ]] && chown "$owner" "$tmp"
            mv -f "$tmp" "$target"
        else
            chmod "$perm" "$target"
            [[ "$GPO_SKIP_CHOWN" -ne 1 && -n "$owner" ]] && chown "$owner" "$target"
        fi
        gpo_selinux_restorecon "$target"
        gpo_changed "[$role/file] updated $dest"
    done < "$pfile"
}

# 3. policy.sysctl
# Format: <key> = <value>  (standard sysctl.conf syntax)
apply_policy_sysctl() {
    local role="$1"
    local pfile="$2"
    [[ -f "$pfile" ]] || return 0

    local target
    target="$(gpo_target_path "$GPO_SYSCTL_FILE")"

    local line key val
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="$(gpo_trim "${line%%#*}")"
        [[ -z "$line" ]] && continue
        if [[ "$line" != *=* ]]; then
            gpo_fail "[$role/sysctl] malformed entry: $line"
            continue
        fi
        key="$(gpo_trim "${line%%=*}")"
        val="$(gpo_trim "${line#*=}")"
        local desired="$key = $val"
        local esc_key
        esc_key="$(printf '%s' "$key" | sed 's/[.[\*^$()+?{|]/\\&/g')"

        local file_dirty=0
        if [[ ! -f "$target" ]] || ! grep -qFx -- "$desired" "$target"; then
            file_dirty=1
        fi

        local live_dirty=0 do_live=0
        if [[ "$GPO_TARGET_ROOT" == "/" || "$GPO_SYSCTL_BIN" != "sysctl" ]]; then
            if command -v "$GPO_SYSCTL_BIN" >/dev/null 2>&1 || [[ -x "$GPO_SYSCTL_BIN" ]]; then
                do_live=1
                local cur_live
                cur_live="$("$GPO_SYSCTL_BIN" -n "$key" 2>/dev/null | tr '\t' ' ' | sed 's/  */ /g; s/^ //; s/ $//' || printf '__ERR__')"
                [[ "$cur_live" != "$val" ]] && live_dirty=1
            fi
        fi

        if [[ "$file_dirty" -eq 0 && "$live_dirty" -eq 0 ]]; then
            gpo_ok "[$role/sysctl] $key = $val"
            continue
        fi
        if [[ "$GPO_DRY_RUN" -eq 1 ]]; then
            gpo_changed "[$role/sysctl] $key = $val"
            continue
        fi

        if [[ "$file_dirty" -eq 1 ]]; then
            mkdir -p "$(dirname "$target")"
            local tmp="$target.gpo.tmp.$$"
            if [[ -f "$target" ]]; then
                if grep -qE "^[[:space:]]*${esc_key}[[:space:]]*=" "$target"; then
                    awk -v pat="^[[:space:]]*${esc_key}[[:space:]]*=" -v repl="$desired" '
                        BEGIN { done = 0 }
                        $0 ~ pat { if (!done) { print repl; done = 1 }; next }
                        { print }
                    ' "$target" > "$tmp"
                else
                    cat "$target" > "$tmp"
                    printf '%s\n' "$desired" >> "$tmp"
                fi
                chmod --reference="$target" "$tmp"
            else
                printf '# Managed by linux-gpo\n%s\n' "$desired" > "$tmp"
                chmod 0644 "$tmp"
            fi
            mv -f "$tmp" "$target"
            gpo_selinux_restorecon "$target"
        fi

        if [[ "$live_dirty" -eq 1 && "$do_live" -eq 1 ]]; then
            if ! "$GPO_SYSCTL_BIN" -w "$key=$val" >/dev/null 2>&1; then
                gpo_fail "[$role/sysctl] sysctl -w $key=$val failed"
                continue
            fi
        fi

        gpo_changed "[$role/sysctl] $key = $val"
    done < "$pfile"
}

# 4. policy.scripts
# Format: <script_name>  (from repo scripts/; run once, re-runs only if script SHA256 changes)
apply_policy_scripts() {
    local role="$1"
    local pfile="$2"
    [[ -f "$pfile" ]] || return 0

    local stamp_dir="$GPO_STATE_DIR/scripts-ran"
    mkdir -p "$stamp_dir"

    local line name
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="$(gpo_trim "${line%%#*}")"
        [[ -z "$line" ]] && continue
        read -r name _ <<< "$line"

        if ! gpo_safe_relpath "$name"; then
            gpo_fail "[$role/scripts] unsafe script name: $name"
            continue
        fi

        local script_path="$GPO_REPO_DIR/scripts/$name"
        if [[ ! -f "$script_path" ]]; then
            gpo_fail "[$role/scripts] script not found: scripts/$name"
            continue
        fi

        local cur_hash stamp_file prev_hash=""
        cur_hash="$(sha256sum "$script_path" | awk '{print $1}')"
        # Flatten any subdirectory slash in stamp filename
        stamp_file="$stamp_dir/${name//\//_}.sha256"
        [[ -f "$stamp_file" ]] && prev_hash="$(tr -d '[:space:]' < "$stamp_file")"

        if [[ "$cur_hash" == "$prev_hash" ]]; then
            gpo_ok "[$role/scripts] $name already ran (${cur_hash:0:12})"
            continue
        fi
        if [[ "$GPO_DRY_RUN" -eq 1 ]]; then
            gpo_changed "[$role/scripts] would run scripts/$name"
            continue
        fi

        local rc=0
        (
            export GPO_TARGET_ROOT GPO_REPO_DIR GPO_STATE_DIR
            bash "$script_path"
        ) || rc=$?

        if [[ "$rc" -ne 0 ]]; then
            gpo_fail "[$role/scripts] scripts/$name exited with status $rc"
            continue
        fi

        printf '%s\n' "$cur_hash" > "$stamp_file"
        gpo_changed "[$role/scripts] ran scripts/$name (${cur_hash:0:12})"
    done < "$pfile"
}

# Helper to reconcile a single systemd unit's enable/mask/active state
_gpo_reconcile_unit() {
    local role="$1" unit="$2" state="$3"

    local cur_en cur_act
    cur_en="$("$GPO_SYSTEMCTL_BIN" is-enabled "$unit" 2>/dev/null || true)"
    cur_act="$("$GPO_SYSTEMCTL_BIN" is-active "$unit" 2>/dev/null || true)"

    local actions=()
    case "$state" in
        present)
            if [[ "$cur_en" == "masked" ]]; then
                actions+=("unmask" "enable")
            elif [[ "$cur_en" != "enabled" && "$cur_en" != "static" ]]; then
                actions+=("enable")
            fi
            [[ "$cur_act" != "active" ]] && actions+=("start")
            ;;
        absent|disabled)
            [[ "$cur_act" == "active" || "$cur_act" == "activating" ]] && actions+=("stop")
            if [[ "$cur_en" == "masked" ]]; then
                actions+=("unmask")
            elif [[ "$cur_en" == "enabled" ]]; then
                actions+=("disable")
            fi
            ;;
        masked)
            [[ "$cur_act" == "active" || "$cur_act" == "activating" ]] && actions+=("stop")
            [[ "$cur_en" != "masked" ]] && actions+=("mask")
            ;;
        *)
            gpo_fail "[$role/services] invalid state '$state' for $unit (expected present/absent/masked)"
            return 1
            ;;
    esac

    if [[ "${#actions[@]}" -eq 0 ]]; then
        gpo_ok "[$role/services] $unit ($state)"
        return 0
    fi

    local detail
    detail="$(IFS=,; printf '%s' "${actions[*]}")"
    if [[ "$GPO_DRY_RUN" -eq 1 ]]; then
        gpo_changed "[$role/services] $unit ($detail)"
        return 0
    fi

    local act
    for act in ${actions[@]+"${actions[@]}"}; do
        if ! "$GPO_SYSTEMCTL_BIN" "$act" "$unit" >/dev/null 2>&1; then
            gpo_fail "[$role/services] systemctl $act $unit failed"
            return 1
        fi
    done
    gpo_changed "[$role/services] $unit ($detail)"
}

# 5. policy.services
# Format: <name> <present|absent|masked> [custom:1|0] [source_dir_in_services]
apply_policy_services() {
    local role="$1"
    local pfile="$2"
    [[ -f "$pfile" ]] || return 0

    if ! command -v "$GPO_SYSTEMCTL_BIN" >/dev/null 2>&1 && [[ ! -x "$GPO_SYSTEMCTL_BIN" ]]; then
        gpo_fail "[$role/services] systemctl not found ($GPO_SYSTEMCTL_BIN)"
        return 1
    fi

    local unit_dir
    unit_dir="$(gpo_target_path "/etc/systemd/system")"

    local line name state custom src
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="$(gpo_trim "${line%%#*}")"
        [[ -z "$line" ]] && continue
        name="" state="" custom="0" src=""
        read -r name state custom src _ <<< "$line"
        custom="${custom:-0}"

        if [[ "$custom" == "1" ]]; then
            src="${src:-$name}"
            if ! gpo_safe_relpath "$src"; then
                gpo_fail "[$role/services] unsafe custom source '$src' for $name"
                continue
            fi
            local src_dir="$GPO_REPO_DIR/services/$src"
            if [[ ! -d "$src_dir" ]]; then
                gpo_fail "[$role/services] custom service dir not found: services/$src"
                continue
            fi

            local timers=() services=() all_units=()
            local units_changed=0
            local uf ubase dest_u
            while IFS= read -r uf; do
                [[ -n "$uf" ]] || continue
                ubase="$(basename "$uf")"
                all_units+=("$ubase")
                case "$ubase" in
                    *.timer)   timers+=("$ubase") ;;
                    *.service) services+=("$ubase") ;;
                esac

                dest_u="$unit_dir/$ubase"
                if [[ ! -f "$dest_u" ]] || ! cmp -s "$uf" "$dest_u"; then
                    if [[ "$GPO_DRY_RUN" -eq 1 ]]; then
                        gpo_changed "[$role/services] install unit /etc/systemd/system/$ubase"
                    else
                        mkdir -p "$unit_dir"
                        cp "$uf" "$dest_u"
                        chmod 0644 "$dest_u"
                        gpo_selinux_restorecon "$dest_u"
                        units_changed=1
                        gpo_changed "[$role/services] installed unit /etc/systemd/system/$ubase"
                    fi
                else
                    gpo_ok "[$role/services] unit /etc/systemd/system/$ubase"
                fi
            done < <(find "$src_dir" -maxdepth 1 -type f | LC_ALL=C sort)

            if [[ "$units_changed" -eq 1 && "$GPO_DRY_RUN" -eq 0 ]]; then
                "$GPO_SYSTEMCTL_BIN" daemon-reload >/dev/null 2>&1 || gpo_fail "[$role/services] daemon-reload failed"
            fi

            # For present: enable+start .timer units if present, otherwise .service units.
            # For absent/masked: apply to all copied units.
            local targets=()
            if [[ "$state" == "present" ]]; then
                if [[ "${#timers[@]}" -gt 0 ]]; then
                    targets=(${timers[@]+"${timers[@]}"})
                else
                    targets=(${services[@]+"${services[@]}"})
                fi
            else
                targets=(${all_units[@]+"${all_units[@]}"})
            fi

            local u
            for u in ${targets[@]+"${targets[@]}"}; do
                _gpo_reconcile_unit "$role" "$u" "$state" || true
            done
        else
            _gpo_reconcile_unit "$role" "$name" "$state" || true
        fi
    done < "$pfile"
}

# Merge policy tables across roles so later roles cleanly override earlier roles (last-role-wins)
# without thrashing packages, files, sysctls, or services on repeated runs.
_gpo_merge_policy_files() {
    local key_col="$1"
    local sep="$2"
    local out_file="$3"
    shift 3

    if [[ $# -eq 0 ]]; then
        : > "$out_file"
        return 0
    fi

    awk -v key_col="$key_col" -v sep="$sep" '
        {
            sub(/#.*/, "")
            gsub(/^[[:space:]]+|[[:space:]]+$/, "")
            if ($0 == "") next
            if (sep == "=") {
                idx = index($0, "=")
                if (idx == 0) {
                    k = $0
                } else {
                    k = substr($0, 1, idx - 1)
                    gsub(/^[[:space:]]+|[[:space:]]+$/, "", k)
                }
            } else {
                k = $(key_col)
            }
            if (!(k in seen)) {
                order[++n] = k
                seen[k] = 1
            }
            val[k] = $0
        }
        END {
            for (i = 1; i <= n; i++) {
                print val[order[i]]
            }
        }
    ' "$@" > "$out_file"
}

# Resolve and apply all configured roles in order (last-role-wins per policy key).
apply_roles() {
    local role rdir
    local pkg_files=() file_files=() sysctl_files=() script_files=() svc_files=()

    for role in "$@"; do
        if ! gpo_safe_relpath "$role"; then
            gpo_fail "Invalid role name: $role"
            continue
        fi
        rdir="$GPO_REPO_DIR/roles/$role"
        if [[ ! -d "$rdir" ]]; then
            gpo_fail "Role directory not found: roles/$role"
            continue
        fi
        gpo_log "INFO" "Loading role: $role"
        [[ -f "$rdir/policy.packages" ]] && pkg_files+=("$rdir/policy.packages")
        [[ -f "$rdir/policy.file" ]]     && file_files+=("$rdir/policy.file")
        [[ -f "$rdir/policy.sysctl" ]]   && sysctl_files+=("$rdir/policy.sysctl")
        [[ -f "$rdir/policy.scripts" ]]  && script_files+=("$rdir/policy.scripts")
        [[ -f "$rdir/policy.services" ]] && svc_files+=("$rdir/policy.services")
    done

    local tmp_dir
    tmp_dir="$(mktemp -d)"

    _gpo_merge_policy_files 1 "ws" "$tmp_dir/policy.packages" ${pkg_files[@]+"${pkg_files[@]}"}
    _gpo_merge_policy_files 2 "ws" "$tmp_dir/policy.file"     ${file_files[@]+"${file_files[@]}"}
    _gpo_merge_policy_files 1 "="  "$tmp_dir/policy.sysctl"   ${sysctl_files[@]+"${sysctl_files[@]}"}
    _gpo_merge_policy_files 1 "ws" "$tmp_dir/policy.scripts"  ${script_files[@]+"${script_files[@]}"}
    _gpo_merge_policy_files 1 "ws" "$tmp_dir/policy.services" ${svc_files[@]+"${svc_files[@]}"}

    apply_policy_packages "effective" "$tmp_dir/policy.packages" || true
    apply_policy_files    "effective" "$tmp_dir/policy.file"     || true
    apply_policy_sysctl   "effective" "$tmp_dir/policy.sysctl"   || true
    apply_policy_scripts  "effective" "$tmp_dir/policy.scripts"  || true
    apply_policy_services "effective" "$tmp_dir/policy.services" || true

    rm -rf "$tmp_dir"
}
