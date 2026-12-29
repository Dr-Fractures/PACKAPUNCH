#!/usr/bin/env bash
#
# packapunch.sh - Interactive nmap wrapper: pick your output, see time estimates,
#                 get follow-up script scans based on what was found.
#
# USAGE: ./packapunch.sh                  interactive scan
#        ./packapunch.sh view <file>      re-filter a saved scan (no rescan)
#        PACKAPUNCH_OUTDIR=/path ./packapunch.sh    override output location
#
# Stage selection:
#   all          host discovery + ONE combined nmap command
#   1,2,7 / 1-4  chosen stages, each confirmed individually
#
# Note: no `set -e` on purpose. Failed scans and declined prompts are
# expected and handled explicitly.
set -uo pipefail

# ---------- Config ----------
# Default output is under /tmp so results are cleared on reboot.
# Set PACKAPUNCH_OUTDIR to persist scans elsewhere.
OUTDIR="${PACKAPUNCH_OUTDIR:-/tmp/packapunch_scans}"
TS="$(date +%Y%m%d_%H%M%S)"
SESSION_DIR="${OUTDIR}/session_${TS}"
INDEX_FILE="${SESSION_DIR}/00_index.txt"
STEP=0
LAST_OUTFILE=""
ALL_MODE=0        # 1 when the user picked "all"
AUTO_CONFIRM=0    # 1 = skip the per-step "Run this command now?" prompt
VIEW="1"          # selected output fields (Enter at the prompt keeps the last pick)
VIEW_RE=""        # custom grep regex (field 9)
HOSTCOUNT=1       # hosts the next scan is expected to touch
GFILES=()         # grepable (-oG) results, used to suggest follow-ups
declare -A DONE_FOLLOWUP=()

# The "all" one-liner. -O needs root, so it's added only when running as root.
ALL_FLAGS="-sV -sC -p- -T4"
[[ $EUID -eq 0 ]] && ALL_FLAGS+=" -O"

# ---------- Stage table ----------
# To add a preset: bump MAX_STAGE and add one line to each array.
# STAGE_ROOT=1 means the stage is skipped when not running as root.
# Stage 1 (host discovery) is special-cased; stage 14 prompts for custom flags.
MAX_STAGE=14
CUSTOM_STAGE=14

declare -A STAGE_LABEL=(
    [1]="Host discovery (ping sweep)"
    [2]="Fast port scan (top 100 ports)"
    [3]="Service/version detection"
    [4]="OS detection"
    [5]="Full TCP port scan (all 65535 ports)"
    [6]="Default NSE script scan"
    [7]="Service + default scripts"
    [8]="Service + default scripts, all ports"
    [9]="Aggressive scan"
    [10]="Aggressive scan, all ports"
    [11]="Full recon (SYN, version, scripts, OS, all ports)"
    [12]="UDP scan (top 50 ports)"
    [13]="Vulnerability scripts"
    [14]="Custom flags (you type them)"
)
declare -A STAGE_SUFFIX=(
    [1]="host_discovery" [2]="fast_port_scan" [3]="service_version"
    [4]="os_detection"   [5]="full_port_scan" [6]="script_scan"
    [7]="sv_sc"          [8]="sv_sc_allports" [9]="aggressive"
    [10]="aggressive_allports" [11]="full_recon" [12]="udp_top50"
    [13]="vuln_scripts"  [14]="custom"
)
declare -A STAGE_FLAGS=(
    [1]="-sn"
    [2]="-T4 --top-ports 100"
    [3]="-sV -T4"
    [4]="-O -T4"
    [5]="-p- -T4"
    [6]="-sC -T4"
    [7]="-sV -sC -T4"
    [8]="-sV -sC -p- -T4"
    [9]="-A -T4"
    [10]="-A -p- -T4"
    [11]="-sS -sV -sC -O -p- -T4"
    [12]="-sU --top-ports 50 -T4"
    [13]="-sV --script vuln -T4"
    [14]=""
)
declare -A STAGE_ROOT=( [4]=1 [11]=1 [12]=1 )

# ---------- Helpers ----------

color() { # color CODE TEXT
    printf '\033[%sm%s\033[0m\n' "$1" "$2"
}

die() { color "31" "Error: $*" >&2; exit 1; }

banner() {
    color "36" "============================================================"
    color "36" " $1"
    color "36" "============================================================"
}

# Prompts go to stderr so ask() can safely be used in $(...)
confirm() { # confirm "prompt" -> returns 0 for yes
    local ans
    printf '\033[33m%s [y/N]: \033[0m' "$1" >&2
    read -r ans || ans=""
    [[ "$ans" =~ ^[Yy]$ ]]
}

ask() { # ask "prompt" "default" -> echoes value
    local ans
    printf '\033[33m%s [%s]: \033[0m' "$1" "$2" >&2
    read -r ans || ans=""
    echo "${ans:-$2}"
}

# Allow IPv4/IPv6/hostname/CIDR/range characters only; no leading dash
# so input can never be parsed as an nmap option.
valid_target() {
    [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._:/-]*$ ]]
}

# Custom nmap flags: letters, digits, space and a few safe punctuation chars.
valid_flags() {
    [[ " $1" == *" -o"* ]] && return 1   # output files are managed by the script
    [[ "$1" =~ ^-[A-Za-z0-9\ ._,:=/-]*$ ]]
}

print_menu() {
    local n root_tag
    for n in $(seq 1 "$MAX_STAGE"); do
        root_tag=""
        [[ "${STAGE_ROOT[$n]:-0}" == "1" ]] && root_tag="  [root]"
        if [[ "$n" == "$CUSTOM_STAGE" ]]; then
            printf '  %2d) %-48s nmap <your flags>\n' "$n" "${STAGE_LABEL[$n]}"
        else
            printf '  %2d) %-48s nmap %s%s\n' "$n" "${STAGE_LABEL[$n]}" "${STAGE_FLAGS[$n]}" "$root_tag"
        fi
    done
    printf '  all) %-47s nmap -sn, then nmap %s\n' "Auto-run, no per-step prompts" "$ALL_FLAGS"
}

# ---------- Time estimates ----------
# Rough LAN figures in seconds per host. Firewalls, Wi-Fi and filtered ports
# can make real scans much slower.

flags_cost() { # flags_cost "nmap flags" -> seconds per host
    local f=" $1 " s=5
    [[ "$f" == *" -sV "* ]] && s=$((s + 25))
    [[ "$f" == *" -sC "* || "$f" == *"--script"* ]] && s=$((s + 15))
    [[ "$f" == *" -O "* ]] && s=$((s + 10))
    [[ "$f" == *" -A "* ]] && s=$((s + 55))
    [[ "$f" == *"--top-ports 100 "* ]] && s=$((s > 10 ? s : 3))
    [[ "$f" == *" -p- "* ]] && s=$((s + 90))
    [[ "$f" == *" -sU "* ]] && s=$((s + 60))
    [[ "$f" == *"vuln"* ]] && s=$((s + 150))
    echo "$s"
}

estimate() { # estimate "flags" hosts -> seconds (hosts are scanned in parallel)
    local per n="$2"
    if [[ " $1 " == *" -sn "* ]]; then
        echo $((3 + n / 20))
        return
    fi
    per="$(flags_cost "$1")"
    echo $((per + per * (n - 1) * 3 / 10))
}

fmt_time() {
    local s="$1"
    if   (( s < 60 ));   then echo "${s}s"
    elif (( s < 3600 )); then echo "$((s / 60))m $((s % 60))s"
    else echo "$((s / 3600))h $((s % 3600 / 60))m"
    fi
}

time_range() { # time_range SECONDS -> "~low - high"
    echo "~$(fmt_time $(( ($1 + 1) / 2 ))) - $(fmt_time $(($1 * 5 / 2)))"
}

count_hosts() { # count_hosts TARGET
    if [[ "$1" =~ ^[0-9.]+/([0-9]+)$ ]] && (( BASH_REMATCH[1] <= 32 )); then
        local n=$((1 << (32 - BASH_REMATCH[1])))
        (( n > 2 )) && n=$((n - 2))
        echo "$n"
    elif [[ "$1" =~ ^[0-9.]+\.([0-9]+)-([0-9]+)$ ]] && (( 10#${BASH_REMATCH[2]} >= 10#${BASH_REMATCH[1]} )); then
        echo $((10#${BASH_REMATCH[2]} - 10#${BASH_REMATCH[1]} + 1))
    else
        echo 1
    fi
}

# ---------- Output selection ----------

choose_view() { # sets VIEW and VIEW_RE
    local ans t ok rc
    {
        echo "What do you want to see from this scan?"
        echo "  1) Open ports + service name    6) NSE script results"
        echo "  2) Service versions             7) Vulnerabilities / CVEs"
        echo "  3) All port states              8) Host up / latency"
        echo "  4) OS / device info             9) Custom grep (your regex)"
        echo "  5) MAC address / vendor"
        echo "  a) all of 1-8                   r) raw nmap output"
    } >&2
    while true; do
        ans="$(ask "Pick one or more, e.g. 1,4,6" "$VIEW")"
        ans="${ans//[[:space:]]/}"
        ans="${ans,,}"
        [[ "$ans" == "a" || "$ans" == "r" ]] && break
        ok=1
        IFS=',' read -ra t <<< "$ans"
        for rc in "${t[@]}"; do [[ "$rc" =~ ^[1-9]$ ]] || ok=0; done
        (( ok && ${#t[@]} )) && break
        color "31" "Use numbers 1-9 separated by commas, or a / r." >&2
    done
    VIEW="$ans"
    if [[ ",$VIEW," == *,9,* ]]; then
        while true; do
            VIEW_RE="$(ask "grep -E pattern (case-insensitive)" "${VIEW_RE:-http|ssh}")"
            printf '' | grep -E -- "$VIEW_RE" >/dev/null 2>&1
            [[ $? -ne 2 ]] && break
            color "31" "Invalid regex." >&2
            VIEW_RE=""
        done
    fi
}

show_view() { # show_view FILE -> print only the chosen fields, grouped by host
    local file="$1" v=",$VIEW,"
    [[ -r "$file" ]] || { color "31" "Cannot read $file" >&2; return 1; }
    color "34" "---------------------- RESULTS (view: $VIEW) ----------------------"
    if [[ "$VIEW" == "r" ]]; then
        cat "$file"
    else
        [[ "$VIEW" == "a" ]] && v=",2,3,4,5,6,7,8,"
        V="$v" RE="${VIEW_RE:-}" awk '
            function want(n) { return index(ENVIRON["V"], "," n ",") > 0 }
            function hdr()   { if (host != "" && !shown) { print "\n== " host; shown = 1 } }
            function out(s)  { hdr(); print "  " s; hits++ }
            function ctx()   { if (port != "" && !portshown) { out(port); portshown = 1 } }
            /^#/ { next }
            /^Nmap scan report for / {
                host = substr($0, 22); shown = 0; port = ""
                if (want(8)) hdr()
                next
            }
            {
                custom = want(9) && tolower($0) ~ tolower(ENVIRON["RE"])
            }
            /^[0-9]+\/(tcp|udp|sctp) / {
                port = $0; portshown = 0
                if (want(3) || (want(2) && $2 ~ /^open/) || custom) { out($0); portshown = 1 }
                else if (want(1) && $2 ~ /^open/) { out(sprintf("%-10s %-14s %s", $1, $2, $3)); portshown = 1 }
                next
            }
            /^Host script results/ { port = "" }
            /^\|/ {
                if (want(6) || custom || (want(7) && $0 ~ /VULNERABLE|CVE-[0-9][0-9][0-9][0-9]-|State:|Risk factor/)) { ctx(); out($0) }
                next
            }
            want(4) && /^(OS details|Running|Aggressive OS guesses|OS CPE|Service Info|Device type)/ { out($0); next }
            want(5) && /^MAC Address/ { out($0); next }
            want(8) && /^Host is / { out($0); next }
            custom { out($0) }
            END { if (!hits) print "(nothing matched - try another view; full output is saved)" }
        ' "$file"
    fi
    color "34" "-------------------------------------------------------------------"
}

review_output() { # offer to re-grep the same results without rescanning
    while confirm "Grep this same scan for different fields?"; do
        choose_view
        show_view "$1"
    done
}

run_step() {
    # run_step "label" "output_suffix" cmd [args...]
    # Sets LAST_OUTFILE to the saved output path, or "" if skipped.
    # Skips the per-step prompt when AUTO_CONFIRM=1.
    local label="$1" suffix="$2"
    shift 2
    local -a cmd=("$@")
    local idx cmd_str outfile status

    # Increment here, not in a $(...) subshell, or STEP never advances.
    STEP=$((STEP + 1))
    printf -v idx '%02d' "$STEP"
    outfile="${SESSION_DIR}/${idx}_${suffix}.txt"
    printf -v cmd_str '%q ' "${cmd[@]}"
    cmd_str="${cmd_str% }"
    LAST_OUTFILE=""

    local gfile="${SESSION_DIR}/${idx}_${suffix}.gnmap"
    local est start flags_only
    flags_only="${cmd[*]:1}"
    est="$(estimate "$flags_only" "$HOSTCOUNT")"

    banner "STEP $idx: $label"
    color "35" "COMMAND TO RUN:"
    echo "  $cmd_str"
    echo "  Estimated time: $(time_range "$est") ($HOSTCOUNT host(s))"
    echo
    [[ "$ALL_MODE" == "1" && "$AUTO_CONFIRM" == "1" ]] || choose_view

    if [[ "$AUTO_CONFIRM" != "1" ]] && ! confirm "Run this command now?"; then
        color "31" "Skipped."
        echo "${idx} | ${label} | ${cmd_str} | SKIPPED" >> "$INDEX_FILE"
        return 0
    fi

    echo ">>> Running... output -> $outfile"
    {
        echo "# Command : $cmd_str"
        echo "# Started : $(date -Iseconds)"
        echo "# ------------------------------------------------------------"
    } > "$outfile"

    start=$SECONDS
    if [[ "$VIEW" == "r" ]]; then
        "${cmd[@]}" -oG "$gfile" 2>&1 | tee -a "$outfile"
        status="${PIPESTATUS[0]}"
    else
        # Full output goes to the file; only progress lines reach the screen.
        "${cmd[@]}" -oG "$gfile" --stats-every 15s 2>&1 | tee -a "$outfile" \
            | grep --line-buffered -E 'Timing:|^Stats:|QUITTING|[Ff]ailed'
        status="${PIPESTATUS[0]}"
    fi

    echo "# Finished: $(date -Iseconds) (exit $status)" >> "$outfile"
    echo "${idx} | ${label} | ${cmd_str} | ${outfile} | exit=${status}" >> "$INDEX_FILE"
    [[ -s "$gfile" ]] && GFILES+=("$gfile")

    if [[ "$status" -ne 0 ]]; then
        color "31" "nmap exited with status $status - output may be incomplete (see $outfile)."
    fi
    color "32" "Done in $(fmt_time $((SECONDS - start))). Full output: $outfile"
    [[ "$VIEW" == "r" ]] || show_view "$outfile"
    [[ "$ALL_MODE" == "1" && "$AUTO_CONFIRM" == "1" ]] || review_output "$outfile"
    echo
    LAST_OUTFILE="$outfile"
}

# ---------- Follow-up scans based on what was found ----------

# key -> description | NSE scripts
declare -A FU_DESC=(
    [http]="Web: titles, headers, methods, common paths"
    [tls]="TLS: certificate and cipher strength"
    [ssh]="SSH: algorithms, host keys, auth methods"
    [smb]="SMB: OS, protocols, signing, shares"
    [ftp]="FTP: anonymous login, system info"
    [smtp]="SMTP: supported commands, open relay"
    [dns]="DNS: recursion, server ID"
    [rdp]="RDP: encryption level, NTLM info"
    [mysql]="MySQL: server info"
    [mssql]="MS SQL: instance and NTLM info"
    [ldap]="LDAP: root DSE"
    [nfs]="NFS/RPC: exports and services"
    [vnc]="VNC: protocol and auth types"
    [telnet]="Telnet: encryption, banner"
    [snmp]="SNMP: system info (UDP)"
    [other]="Other services: banner grab"
)
declare -A FU_SCRIPTS=(
    [http]="http-title,http-server-header,http-headers,http-methods,http-enum"
    [tls]="ssl-cert,ssl-enum-ciphers"
    [ssh]="ssh2-enum-algos,ssh-hostkey,ssh-auth-methods"
    [smb]="smb-os-discovery,smb-protocols,smb2-security-mode,smb2-capabilities,smb-enum-shares"
    [ftp]="ftp-anon,ftp-syst"
    [smtp]="smtp-commands,smtp-open-relay"
    [dns]="dns-recursion,dns-nsid"
    [rdp]="rdp-enum-encryption,rdp-ntlm-info"
    [mysql]="mysql-info"
    [mssql]="ms-sql-info,ms-sql-ntlm-info"
    [ldap]="ldap-rootdse"
    [nfs]="nfs-showmount,rpcinfo"
    [vnc]="vnc-info,vnc-title"
    [telnet]="telnet-encryption,banner"
    [snmp]="snmp-info,snmp-sysdescr"
    [other]="banner"
)
FU_ORDER=(http tls ssh smb ftp smtp dns rdp mysql mssql ldap nfs vnc telnet snmp other)

found_services() { # prints: host port proto service  (open ports only)
    (( ${#GFILES[@]} )) || return 0
    awk -F'\t' '
        /^Host: / {
            split($1, h, " ")
            for (i = 2; i <= NF; i++) {
                if ($i !~ /^Ports: /) continue
                n = split(substr($i, 8), p, ", ")
                for (j = 1; j <= n; j++) {
                    split(p[j], f, "/")
                    if (f[2] == "open") print h[2], f[1], f[3], (f[5] == "" ? "unknown" : f[5])
                }
            }
        }
    ' "${GFILES[@]}" | sort -u
}

categories_for() { # categories_for port proto service
    local port="$1" proto="$2" svc="${3%\?}" hit=0
    if [[ "$proto" == "udp" ]]; then
        case "$svc" in
            snmp) echo snmp ;;
            domain) echo dns ;;
        esac
        return
    fi
    [[ "$svc" == ssl\|* || "$svc" == *https* || "$port" == 443 || "$port" == 8443 ]] && { echo tls; hit=1; }
    case "$svc" in
        *http*)                          echo http ;;
        ssh)                             echo ssh ;;
        microsoft-ds|netbios-ssn)        echo smb ;;
        ftp)                             echo ftp ;;
        smtp*|submission)                echo smtp ;;
        domain)                          echo dns ;;
        ms-wbt-server)                   echo rdp ;;
        mysql)                           echo mysql ;;
        ms-sql*)                         echo mssql ;;
        ldap*)                           echo ldap ;;
        nfs|rpcbind)                     echo nfs ;;
        vnc*)                            echo vnc ;;
        telnet)                          echo telnet ;;
        *) (( hit )) || echo other ;;
    esac
}

run_followup() { # run_followup "label" suffix scripts "host port proto" lines
    local label="$1" suffix="$2" scripts="$3" data="$4"
    local proto ports h
    local -a hosts cmd
    for proto in tcp udp; do
        ports="$(awk -v p="$proto" '$3 == p {print $2}' <<< "$data" | sort -un | paste -sd,)"
        [[ -n "$ports" ]] || continue
        if [[ "$proto" == "udp" && $EUID -ne 0 ]]; then
            color "33" "Skipping UDP follow-up: requires root."
            continue
        fi
        mapfile -t hosts < <(awk -v p="$proto" '$3 == p {print $1}' <<< "$data" | sort -u)
        cmd=(nmap -Pn -sV -T4)
        [[ "$proto" == "udp" ]] && cmd+=(-sU)
        cmd+=(--script "$scripts" -p "$ports" "${hosts[@]}")
        HOSTCOUNT=${#hosts[@]}
        run_step "$label" "$suffix" "${cmd[@]}"
    done
}

followup_loop() {
    local found host port proto svc cat key pick part n all_lines names
    local -a keys picks
    local -A data
    AUTO_CONFIRM=0
    while true; do
        found="$(found_services)"
        if [[ -z "$found" ]]; then
            echo "No open ports recorded, so there are no follow-up scans to suggest."
            return
        fi
        data=()
        all_lines=""
        while read -r host port proto svc; do
            all_lines+="$host $port $proto"$'\n'
            for cat in $(categories_for "$port" "$proto" "$svc"); do
                data[$cat]+="$host $port $proto"$'\n'
            done
        done <<< "$found"

        banner "Follow-up scans (based on services found)"
        keys=()
        n=0
        for key in "${FU_ORDER[@]}"; do
            [[ -n "${data[$key]:-}" ]] || continue
            n=$((n + 1))
            keys+=("$key")
            names="$(awk 'NF {print $1 ":" $2}' <<< "${data[$key]}" | sort -u | head -4 | paste -sd' ')"
            printf '  %2d) %-46s %s%s\n' "$n" "${FU_DESC[$key]}" "$names" \
                "$([[ -n "${DONE_FOLLOWUP[$key]:-}" ]] && echo '  (done)')"
        done
        echo "   v) Vulnerability scripts against all open ports"
        echo "   c) Your own NSE scripts against all open ports"
        echo "   0) Finish"
        echo
        pick="$(ask "Run which follow-ups? e.g. 1,3" "0")"
        pick="${pick//[[:space:]]/}"
        [[ "$pick" == "0" ]] && return
        IFS=',' read -ra picks <<< "${pick,,}"
        for part in "${picks[@]}"; do
            if [[ "$part" == "v" ]]; then
                run_followup "Vulnerability scripts" "fu_vuln" "vuln" "$all_lines"
            elif [[ "$part" == "c" ]]; then
                names="$(ask "Script names or categories, comma separated" "default,safe")"
                if [[ "$names" =~ ^[A-Za-z0-9*][A-Za-z0-9*_,.-]*$ ]]; then
                    run_followup "Scripts: $names" "fu_custom" "$names" "$all_lines"
                else
                    color "31" "Invalid script list."
                fi
            elif [[ "$part" =~ ^[0-9]+$ ]] && (( 10#$part >= 1 && 10#$part <= ${#keys[@]} )); then
                key="${keys[10#$part - 1]}"
                run_followup "${FU_DESC[$key]}" "fu_$key" "${FU_SCRIPTS[$key]}" "${data[$key]}"
                [[ -n "$LAST_OUTFILE" ]] && DONE_FOLLOWUP[$key]=1
            else
                color "31" "Ignoring: '$part'"
            fi
        done
    done
}

# ---------- Preflight ----------

if [[ "${1:-}" == "view" ]]; then
    [[ -n "${2:-}" && -r "${2:-}" ]] || die "Usage: packapunch view <saved scan .txt>"
    choose_view
    show_view "$2"
    review_output "$2"
    exit 0
fi

command -v nmap >/dev/null 2>&1 || die "nmap not found. Install it first (sudo apt install nmap)."
command -v ip   >/dev/null 2>&1 || die "'ip' (iproute2) not found."

trap 'echo; color "31" "Interrupted."; exit 130' INT

umask 077
mkdir -p "$SESSION_DIR" || die "Cannot create $SESSION_DIR"

# ---------- Start ----------

banner "PackAPunch - Interactive Nmap Recon Wrapper"
echo
color "31" "DISCLAIMER: Only scan networks and hosts you own or have explicit,"
color "31" "written authorization to test. Unauthorized scanning may violate"
color "31" "the Computer Fraud and Abuse Act (or local equivalent) and other laws."
echo
if ! confirm "I confirm I am authorized to scan the target network"; then
    color "31" "Authorization not confirmed. Exiting."
    rmdir "$SESSION_DIR" 2>/dev/null
    exit 1
fi
echo

echo "Session output directory: $SESSION_DIR"
{
    echo "# PackAPunch session $TS"
    echo "# idx | label | command | outfile | status"
} > "$INDEX_FILE"

if [[ $EUID -ne 0 ]]; then
    color "33" "Note: not running as root - stages marked [root] are skipped, -O is left out of 'all', and SYN scans fall back to TCP connect scans. Use sudo for full functionality."
    echo
fi

# ---------- Auto-detect gateway / interface / subnet ----------

banner "Network Auto-Detection"

DEFAULT_IFACE="$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')"
DEFAULT_GW="$(ip route show default 2>/dev/null | awk '/default/ {print $3; exit}')"
CIDR=""
if [[ -n "$DEFAULT_IFACE" ]]; then
    CIDR="$(ip -o -f inet addr show "$DEFAULT_IFACE" 2>/dev/null | awk '{print $4; exit}')"
fi

echo "Detected interface  : ${DEFAULT_IFACE:-none found}"
echo "Detected gateway    : ${DEFAULT_GW:-none found}"
echo "Detected local CIDR : ${CIDR:-none found}"
echo

if [[ -z "$CIDR" ]]; then
    color "31" "Could not auto-detect a subnet."
    CIDR="$(ask "Enter target subnet manually (CIDR notation)" "192.168.1.0/24")"
elif ! confirm "Use detected subnet $CIDR for scanning?"; then
    CIDR="$(ask "Enter target subnet" "$CIDR")"
fi

valid_target "$CIDR" || die "Invalid target: '$CIDR'"

# Warn on very large IPv4 ranges
if [[ "$CIDR" =~ ^[0-9.]+/([0-9]+)$ ]] && (( BASH_REMATCH[1] < 16 )); then
    color "33" "Warning: /${BASH_REMATCH[1]} covers a very large address space."
    confirm "Continue anyway?" || { color "31" "Aborted."; exit 0; }
fi

TARGET="$CIDR"
echo "Target set to: $TARGET"
echo

# ---------- Scan plan ----------

banner "Scan Plan"
echo "Choose which stages to run against $TARGET."
echo "Individual stages show the exact nmap command and ask before each one."
echo "'all' runs host discovery and one combined scan with no further prompts."
echo
print_menu
echo
echo "All output is saved to: $SESSION_DIR"
echo "An index file correlating steps to commands is at: $INDEX_FILE"
echo
color "33" "Enter stage numbers, e.g. '1,2,7' or '1-4,9', or 'all'."
color "33" "If stage 1 runs, the other stages scan only the live hosts it finds;"
color "33" "otherwise they scan the full target."
echo

SELECTION="$(ask "Stages to run" "all")"

declare -A RUN_STAGE=()
for n in $(seq 1 "$MAX_STAGE"); do RUN_STAGE[$n]=0; done

if [[ "${SELECTION,,}" == "all" ]]; then
    ALL_MODE=1
    AUTO_CONFIRM=1
    RUN_STAGE[1]=1
else
    IFS=',' read -ra PARTS <<< "$SELECTION"
    for part in "${PARTS[@]}"; do
        part="${part//[[:space:]]/}"
        if [[ "$part" =~ ^([0-9]+)-([0-9]+)$ ]]; then
            lo=$((10#${BASH_REMATCH[1]})); hi=$((10#${BASH_REMATCH[2]}))
            if (( lo >= 1 && hi <= MAX_STAGE && lo <= hi )); then
                for ((n = lo; n <= hi; n++)); do RUN_STAGE[$n]=1; done
            else
                color "31" "Ignoring out-of-range entry: '$part'"
            fi
        elif [[ "$part" =~ ^[0-9]+$ ]]; then
            n=$((10#$part))
            if (( n >= 1 && n <= MAX_STAGE )); then
                RUN_STAGE[$n]=1
            else
                color "31" "Ignoring out-of-range entry: '$part'"
            fi
        elif [[ -n "$part" ]]; then
            color "31" "Ignoring unrecognized entry: '$part'"
        fi
    done
fi

CHOSEN=""
for n in $(seq 1 "$MAX_STAGE"); do
    [[ "${RUN_STAGE[$n]}" == "1" ]] && CHOSEN+="$n "
done
[[ -n "$CHOSEN" ]] || { color "31" "No valid stages selected. Exiting."; exit 0; }

if [[ "$ALL_MODE" == "1" ]]; then
    echo "Selected: all (auto-run, no per-step prompts)"
    echo "  1) nmap -sn $TARGET"
    echo "  2) nmap $ALL_FLAGS <live hosts, or $TARGET if none found>"
else
    echo "Selected stages: $CHOSEN"
fi
echo

banner "Estimated Scan Time"
N="$(count_hosts "$TARGET")"
TOTAL=0
plan_line() { # plan_line "label" "flags"
    local s
    s="$(estimate "$2" "$N")"
    TOTAL=$((TOTAL + s))
    printf '  %-52s %s\n' "$1" "$(time_range "$s")"
}
if [[ "$ALL_MODE" == "1" ]]; then
    plan_line "${STAGE_LABEL[1]}" "-sn"
    plan_line "Combined scan" "$ALL_FLAGS"
else
    for n in $CHOSEN; do
        [[ "${STAGE_ROOT[$n]:-0}" == "1" && $EUID -ne 0 ]] && continue
        if [[ "$n" == "$CUSTOM_STAGE" ]]; then
            echo "  Custom flags: estimated after you type them"
            continue
        fi
        plan_line "${STAGE_LABEL[$n]}" "${STAGE_FLAGS[$n]}"
    done
fi
color "32" "  TOTAL: $(time_range "$TOTAL")"
echo "  Worst case assumes all $N address(es) are live."
[[ "${RUN_STAGE[1]}" == "1" ]] && echo "  Each step is re-estimated once live hosts are known."
echo

if [[ "$ALL_MODE" == "1" ]]; then
    choose_view    # asked once so 'all' can run unattended
    echo
fi

confirm "Proceed against $TARGET?" || { color "31" "Aborted by user."; exit 0; }
echo

# ---------- Run stages ----------

# Targets for later stages: the full target, or -iL <live hosts> after stage 1.
TARGET_ARGS=("$TARGET")
HOSTCOUNT="$(count_hosts "$TARGET")"

if [[ "${RUN_STAGE[1]}" == "1" ]]; then
    read -ra flags <<< "${STAGE_FLAGS[1]}"
    run_step "${STAGE_LABEL[1]}" "${STAGE_SUFFIX[1]}" nmap "${flags[@]}" "$TARGET"

    if [[ -n "$LAST_OUTFILE" ]]; then
        LIVE_HOSTS_FILE="${SESSION_DIR}/live_hosts.txt"
        awk '/^Host: / && /Status: Up/ {print $2}' "${LAST_OUTFILE%.txt}.gnmap" > "$LIVE_HOSTS_FILE" 2>/dev/null

        if [[ -s "$LIVE_HOSTS_FILE" ]]; then
            color "32" "Found $(wc -l < "$LIVE_HOSTS_FILE") live host(s). Saved to $LIVE_HOSTS_FILE"
            TARGET_ARGS=(-iL "$LIVE_HOSTS_FILE")
            HOSTCOUNT="$(wc -l < "$LIVE_HOSTS_FILE")"
        else
            color "33" "No live hosts parsed (hosts may block ping)."
            # An unattended all-ports scan of the whole range is worth one extra check.
            if [[ "$ALL_MODE" == "1" ]]; then
                confirm "Scan the full target $TARGET anyway?" || { color "31" "Aborted."; exit 0; }
            else
                color "33" "Falling back to full target."
            fi
        fi
        echo
    fi
fi

if [[ "$ALL_MODE" == "1" ]]; then
    read -ra flags <<< "$ALL_FLAGS"
    run_step "Combined scan (all)" "all_combined" nmap "${flags[@]}" "${TARGET_ARGS[@]}"
else
    for n in $(seq 2 "$MAX_STAGE"); do
        [[ "${RUN_STAGE[$n]}" == "1" ]] || continue

        if [[ "${STAGE_ROOT[$n]:-0}" == "1" && $EUID -ne 0 ]]; then
            color "33" "Skipping stage $n (${STAGE_LABEL[$n]}): requires root."
            echo
            continue
        fi

        label="${STAGE_LABEL[$n]}"
        flag_str="${STAGE_FLAGS[$n]}"

        if [[ "$n" == "$CUSTOM_STAGE" ]]; then
            flag_str="$(ask "Enter nmap flags (no target)" "-sV -sC -p-")"
            if ! valid_flags "$flag_str"; then
                color "31" "Invalid flags (must start with '-', letters/digits/. , : = / only). Skipping custom stage."
                echo
                continue
            fi
            label="Custom: $flag_str"
        fi

        read -ra flags <<< "$flag_str"
        run_step "$label" "${STAGE_SUFFIX[$n]}" nmap "${flags[@]}" "${TARGET_ARGS[@]}"
    done
fi

# ---------- Follow-ups ----------

if [[ "$ALL_MODE" == "1" && -n "$LAST_OUTFILE" ]]; then
    AUTO_CONFIRM=0
    review_output "$LAST_OUTFILE"
fi
followup_loop

# ---------- Wrap up ----------

banner "Session Complete"
echo "All results saved under: $SESSION_DIR"
echo "Index of steps: $INDEX_FILE"
echo
column -t -s'|' "$INDEX_FILE" 2>/dev/null || cat "$INDEX_FILE"
echo
color "32" "Done."
