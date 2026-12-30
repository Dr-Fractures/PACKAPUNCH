#!/usr/bin/env bash
#
# PackAPunch - User-friendly Nmap scanner
#
# USAGE:
#   ./packapunch.sh
#   ./packapunch.sh view <saved_scan.txt>
#
# Optional:
#   PACKAPUNCH_OUTDIR=/path ./packapunch.sh
#
# The user selects WHAT information they want.
# PackAPunch automatically selects the appropriate Nmap flags.
#
# Only scan systems you own or have permission to test.

set -uo pipefail

# ============================================================
# CONFIGURATION
# ============================================================

OUTDIR="${PACKAPUNCH_OUTDIR:-/tmp/packapunch_scans}"
TS="$(date +%Y%m%d_%H%M%S)"
SESSION_DIR="${OUTDIR}/session_${TS}"
INDEX_FILE="${SESSION_DIR}/00_index.txt"

STEP=0
LAST_OUTFILE=""
VIEW="a"
VIEW_RE=""
NSE=""
PORT_ARGS=()
TARGET=""
HOSTCOUNT=1
TARGET_ARGS=()
GFILES=()

declare -A DONE_FOLLOWUP=()

# ============================================================
# COLORS
# ============================================================

RESET='\033[0m'
BLUE='\033[1;34m'
CYAN='\033[1;36m'
GREEN='\033[1;32m'
YELLOW='\033[1;33m'
RED='\033[1;31m'
WHITE='\033[1;37m'
GRAY='\033[0;90m'

color() {
    printf '%b%s%b\n' "$1" "$2" "$RESET"
}

banner() {
    echo
    color "$CYAN" "============================================================"
    color "$WHITE" "  $1"
    color "$CYAN" "============================================================"
    echo
}

success() { color "$GREEN" "  [OK] $*"; }
notice()  { color "$YELLOW" "  [INFO] $*"; }
error()   { color "$RED" "  [ERROR] $*" >&2; }
die()     { error "$*"; exit 1; }

confirm() {
    local ans
    printf '%b%s [y/N]: %b' "$YELLOW" "$1" "$RESET" >&2
    read -r ans || ans=""
    [[ "$ans" =~ ^[Yy]$ ]]
}

ask() {
    local ans
    printf '%b%s [%s]: %b' "$CYAN" "$1" "$2" "$RESET" >&2
    read -r ans || ans=""
    echo "${ans:-$2}"
}

# ============================================================
# VALIDATION
# ============================================================

valid_target() {
    [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._:/-]*$ ]]
}

valid_regex() {
    printf '' | grep -E -- "$1" >/dev/null 2>&1
    [[ $? -ne 2 ]]
}

# ============================================================
# TIME ESTIMATES
# ============================================================

flags_cost() {
    local f=" $1 "
    local s=5

    [[ "$f" == *" -sV "* ]] && s=$((s + 25))
    [[ "$f" == *" -sC "* || "$f" == *"--script"* ]] && s=$((s + 25))
    [[ "$f" == *" -O "* ]] && s=$((s + 10))
    [[ "$f" == *" -p- "* ]] && s=$((s + 90))
    [[ "$f" == *" -sU "* ]] && s=$((s + 60))
    [[ "$f" == *"vuln"* ]] && s=$((s + 120))

    echo "$s"
}

estimate() {
    local per
    if [[ " $1 " == *" -sn "* ]]; then
        echo $((3 + $2 / 20))
        return
    fi

    per="$(flags_cost "$1")"
    echo $((per + per * ($2 - 1) * 3 / 10))
}

fmt_time() {
    local s="$1"

    if (( s < 60 )); then
        echo "${s}s"
    elif (( s < 3600 )); then
        echo "$((s / 60))m $((s % 60))s"
    else
        echo "$((s / 3600))h $((s % 3600 / 60))m"
    fi
}

time_range() {
    echo "~$(fmt_time $((($1 + 1) / 2))) - $(fmt_time $(($1 * 5 / 2)))"
}

count_hosts() {
    if [[ "$1" =~ ^[0-9.]+/([0-9]+)$ ]] &&
       (( BASH_REMATCH[1] <= 32 )); then

        local n=$((1 << (32 - BASH_REMATCH[1])))
        (( n > 2 )) && n=$((n - 2))
        echo "$n"

    else
        echo 1
    fi
}

# ============================================================
# INFORMATION SELECTION
# ============================================================

choose_view() {
    local ans
    local -a selections
    local item ok

    banner "What Information Would You Like to Find?"

    echo "  1) Open ports and services"
    echo "  2) Service versions"
    echo "  3) All port states"
    echo "  4) Operating system and device information"
    echo "  5) MAC address and vendor"
    echo "  6) Script results"
    echo "  7) Vulnerabilities and CVEs"
    echo "  8) Live hosts and response times"
    echo "  9) Custom search"
    echo
    color "$GREEN" "  A) Everything"
    color "$WHITE" "  R) Raw Nmap output"
    echo

    while true; do
        ans="$(ask "Select information (example: 1,4,7)" "a")"
        ans="${ans//[[:space:]]/}"
        ans="${ans,,}"

        if [[ "$ans" == "a" || "$ans" == "r" ]]; then
            break
        fi

        ok=1
        IFS=',' read -ra selections <<< "$ans"

        for item in "${selections[@]}"; do
            [[ "$item" =~ ^[1-9]$ ]] || ok=0
        done

        if (( ok )) && ((${#selections[@]} > 0)); then
            break
        fi

        error "Enter numbers 1-9 separated by commas, A, or R."
    done

    VIEW="$ans"

    if [[ ",$VIEW," == *,9,* ]]; then
        while true; do
            VIEW_RE="$(ask "Enter search pattern" "http|ssh|ftp")"

            if valid_regex "$VIEW_RE"; then
                break
            fi

            error "Invalid regular expression."
        done
    fi
}

has_selection() {
    [[ "$VIEW" == "a" ]] && return 0
    [[ "$VIEW" == "r" ]] && return 0
    [[ ",$VIEW," == *",$1,"* ]]
}

# ============================================================
# NSE SCRIPT SELECTION
# ============================================================

valid_scripts() {
    [[ "$1" =~ ^[A-Za-z0-9*][A-Za-z0-9*_,.-]*$ ]] &&
        nmap --script-help "$1" >/dev/null 2>&1
}

choose_scripts() {   # sets NSE; $1 = suggested default
    local def="${1:-default}" ans item word out ok
    local -a items
    local -A preset=(
        [1]=default [2]=safe [3]=vuln [4]=discovery
        [5]="http-title,http-headers,http-methods,http-enum"
        [6]="smb-os-discovery,smb-protocols,smb2-security-mode,smb-enum-shares"
        [7]="ssh2-enum-algos,ssh-hostkey,ssh-auth-methods"
        [8]="ssl-cert,ssl-enum-ciphers"
        [9]="ftp-anon,ftp-syst"
    )
    banner "Which NSE Scripts?"
    echo "  1) default     4) discovery    7) SSH"
    echo "  2) safe        5) Web/HTTP     8) TLS/SSL"
    echo "  3) vuln        6) SMB          9) FTP"
    echo
    echo "  Or type script names:  http-title,ssl-cert"
    echo "  Search by keyword:     ?smb"
    echo

    while true; do
        ans="$(ask "Scripts (numbers or names)" "$def")"
        ans="${ans//[[:space:]]/}"

        if [[ "$ans" == \?* ]]; then
            word="${ans#\?}"
            nmap --script-help "*${word//[^A-Za-z0-9_-]/}*" 2>/dev/null |
                awk '/^[a-z0-9][a-z0-9_-]*$/ {print "    " $0}'
            continue
        fi

        out=""
        ok=1
        IFS=',' read -ra items <<< "$ans"
        for item in "${items[@]}"; do
            [[ "$item" =~ ^[1-9]$ ]] && item="${preset[$item]}"
            [[ -n "$item" ]] && out+="${out:+,}$item"
        done
        [[ -n "$out" ]] && valid_scripts "$out" || ok=0

        (( ok )) && break
        error "Unknown script or category. Try ?keyword to search."
    done
    NSE="$out"
}

choose_ports() {
    local ans
    while true; do
        ans="$(ask "Ports: Enter = top 1000, 'all', or a list like 22,80,443" "top")"
        case "$ans" in
            top) PORT_ARGS=(); return ;;
            all) PORT_ARGS=(-p-); return ;;
        esac
        [[ "$ans" =~ ^[0-9,-]+$ ]] && { PORT_ARGS=(-p "$ans"); return; }
        error "Invalid port list."
    done
}

# ============================================================
# AUTOMATIC SCAN PLANNING
# ============================================================

build_scan_flags() {
    SCAN_FLAGS=()

    if [[ "$VIEW" == "a" ]]; then
        SCAN_FLAGS=(-sV --script "$NSE" -p- -T4)

        if [[ $EUID -eq 0 ]]; then
            SCAN_FLAGS+=(-O)
        fi

        return
    fi

    if [[ "$VIEW" == "r" ]]; then
        SCAN_FLAGS=(-sV -T4 --top-ports 1000)
        return
    fi

    # Open ports and service names
    if has_selection 1; then
        SCAN_FLAGS+=(-sV)
    fi

    # Service versions
    if has_selection 2; then
        [[ " ${SCAN_FLAGS[*]} " == *" -sV "* ]] ||
            SCAN_FLAGS+=(-sV)
    fi

    # All port states
    if has_selection 3; then
        SCAN_FLAGS+=(-p- --reason)
    fi

    # OS and device information
    if has_selection 4; then
        if [[ $EUID -eq 0 ]]; then
            SCAN_FLAGS+=(-O)
        else
            notice "OS detection requires root privileges. Skipping this option."
        fi
    fi

    # NSE scripts (6 = your pick, 7 = vuln checks)
    if has_selection 6 || has_selection 7; then
        [[ " ${SCAN_FLAGS[*]} " == *" -sV "* ]] || SCAN_FLAGS+=(-sV)
        SCAN_FLAGS+=(--script "$NSE")
        if ! has_selection 3; then
            SCAN_FLAGS+=("${PORT_ARGS[@]}")
        fi
    fi

    # If no port scanning is necessary, don't run a port scan.
    if ((${#SCAN_FLAGS[@]})); then
        SCAN_FLAGS+=(-T4)

        # OS detection works best with open and closed ports.
        if has_selection 4 && ! has_selection 3 && ((${#PORT_ARGS[@]} == 0)); then
            SCAN_FLAGS+=(--top-ports 1000)
        fi
    fi
}

# ============================================================
# RESULTS DISPLAY
# ============================================================

show_view() {
    local file="$1"

    [[ -r "$file" ]] || {
        error "Cannot read $file"
        return 1
    }

    banner "Scan Results"

    if [[ "$VIEW" == "r" ]]; then
        cat "$file"
        return
    fi

    local v=",$VIEW,"
    [[ "$VIEW" == "a" ]] && v=",1,2,3,4,5,6,7,8,"

    V="$v" RE="${VIEW_RE:-}" awk '

    function want(n) {
        return index(ENVIRON["V"], "," n ",") > 0
    }

    function hdr() {
        if (host != "" && !shown) {
            print ""
            print "  HOST: " host
            shown = 1
        }
    }

    function out(s) {
        hdr()
        print "    " s
        hits++
    }

    function ctx() {
        if (port != "" && !portshown) {
            out(port)
            portshown = 1
        }
    }

    /^# Command/ { next }
    /^# Started/ { next }
    /^# Finished/ { next }
    /^# -/ { next }

    /^Nmap scan report for / {
        host = substr($0, 22)
        shown = 0
        port = ""

        if (want(8)) hdr()
        next
    }

    {
        custom = want(9) &&
            tolower($0) ~ tolower(ENVIRON["RE"])
    }

    /^[0-9]+\/(tcp|udp|sctp) / {
        port = $0
        portshown = 0

        if (want(3) || (want(2) && $2 ~ /^open/) || custom) {
            out($0)
            portshown = 1
        }
        else if (want(1) && $2 ~ /^open/) {
            out(sprintf("%-10s %-14s %s", $1, $2, $3))
            portshown = 1
        }

        next
    }

    /^Host script results/ {
        port = ""
    }

    /^\|/ {
        if (want(6) || custom ||
            (want(7) && $0 ~ /VULNERABLE|CVE-[0-9][0-9][0-9][0-9]-|State:|Risk factor/)) {
            ctx()
            out($0)
        }
        next
    }

    want(4) && /^(OS details|Running|Aggressive OS guesses|OS CPE|Service Info|Device type)/ {
        out($0)
        next
    }

    want(5) && /^MAC Address/ {
        out($0)
        next
    }

    want(8) && /^Host is / {
        out($0)
        next
    }

    custom {
        out($0)
    }

    END {
        if (!hits)
            print "  No matching information found."
    }

    ' "$file"

    echo
    color "$GRAY" "  Full results are saved in the session directory."
}

review_output() {
    while confirm "Search these results again?"; do
        local old_view="$VIEW"
        local old_regex="$VIEW_RE"

        choose_view
        show_view "$1"

        # Keep the latest selection for subsequent scans.
    done
}

# ============================================================
# RUN NMAP
# ============================================================

run_step() {
    local label="$1"
    local suffix="$2"
    shift 2

    local -a cmd=("$@")
    local idx outfile gfile cmd_str status start

    STEP=$((STEP + 1))
    printf -v idx '%02d' "$STEP"

    outfile="${SESSION_DIR}/${idx}_${suffix}.txt"
    gfile="${SESSION_DIR}/${idx}_${suffix}.gnmap"

    printf -v cmd_str '%q ' "${cmd[@]}"
    cmd_str="${cmd_str% }"

    local flags_only="${cmd[*]:1}"
    local est
    est="$(estimate "$flags_only" "$HOSTCOUNT")"

    banner "$label"

    color "$BLUE" "COMMAND"
    echo "  $cmd_str"
    echo
    color "$BLUE" "ESTIMATED TIME"
    echo "  $(time_range "$est")"
    echo

    if ! confirm "Run scan?"; then
        notice "Scan skipped."
        echo "$idx | $label | SKIPPED" >> "$INDEX_FILE"
        LAST_OUTFILE=""
        return 0
    fi

    {
        echo "# Command: $cmd_str"
        echo "# Started: $(date -Iseconds)"
        echo "# ------------------------------------------------------------"
    } > "$outfile"

    echo
    notice "Scanning... results are being saved."

    start=$SECONDS

    if [[ "$VIEW" == "r" ]]; then
        "${cmd[@]}" -oG "$gfile" --stats-every 15s 2>&1 |
            tee -a "$outfile"

        status="${PIPESTATUS[0]}"
    else
        "${cmd[@]}" -oG "$gfile" --stats-every 15s 2>&1 |
            tee -a "$outfile" |
            grep --line-buffered -E 'Timing:|^Stats:|QUITTING|[Ff]ailed'

        status="${PIPESTATUS[0]}"
    fi

    echo "# Finished: $(date -Iseconds) (exit $status)" >> "$outfile"

    echo "$idx | $label | $cmd_str | $outfile | exit=$status" >> "$INDEX_FILE"

    [[ -s "$gfile" ]] && GFILES+=("$gfile")

    echo

    if [[ "$status" -eq 0 ]]; then
        success "Scan completed in $(fmt_time $((SECONDS - start)))."
    else
        error "Nmap exited with status $status. Results may be incomplete."
    fi

    color "$GRAY" "  Saved: $outfile"

    LAST_OUTFILE="$outfile"

    if [[ "$suffix" != "discovery" ]]; then
        choose_view
        show_view "$outfile"
        review_output "$outfile"
    fi
}

# ============================================================
# FOLLOW-UP SERVICE DETECTION
# ============================================================

declare -A FU_DESC=(
    [http]="HTTP - Web server information"
    [tls]="TLS - Certificates and encryption"
    [ssh]="SSH - Algorithms and authentication"
    [smb]="SMB - File sharing information"
    [ftp]="FTP - Anonymous access and server info"
    [smtp]="SMTP - Mail server information"
    [dns]="DNS - DNS server information"
    [rdp]="RDP - Remote desktop information"
    [mysql]="MySQL - Database information"
    [mssql]="MSSQL - Database information"
    [ldap]="LDAP - Directory information"
    [nfs]="NFS - Network file sharing"
    [vnc]="VNC - Remote desktop information"
    [telnet]="Telnet - Connection information"
    [other]="Other - Service banner information"
)

declare -A FU_SCRIPTS=(
    [http]="http-title,http-server-header,http-headers,http-methods"
    [tls]="ssl-cert,ssl-enum-ciphers"
    [ssh]="ssh2-enum-algos,ssh-hostkey,ssh-auth-methods"
    [smb]="smb-os-discovery,smb-protocols,smb2-security-mode,smb-enum-shares"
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
    [other]="banner"
)

FU_ORDER=(http tls ssh smb ftp smtp dns rdp mysql mssql ldap nfs vnc telnet other)

found_services() {
    ((${#GFILES[@]})) || return 0

    awk -F'\t' '
        /^Host: / {
            split($1, h, " ")

            for (i = 2; i <= NF; i++) {
                if ($i !~ /^Ports: /) continue

                n = split(substr($i, 8), p, ", ")

                for (j = 1; j <= n; j++) {
                    split(p[j], f, "/")

                    if (f[2] == "open")
                        print h[2], f[1], f[3], (f[5] == "" ? "unknown" : f[5])
                }
            }
        }
    ' "${GFILES[@]}" | sort -u
}

categories_for() {
    local port="$1"
    local proto="$2"
    local svc="${3%\?}"
    local hit=0

    if [[ "$proto" == "udp" ]]; then
        case "$svc" in
            snmp) echo snmp ;;
            domain) echo dns ;;
        esac
        return
    fi

    [[ "$svc" == ssl\|* || "$svc" == *https* ||
       "$port" == 443 || "$port" == 8443 ]] && {
        echo tls
        hit=1
    }

    case "$svc" in
        *http*)                    echo http ;;
        ssh)                       echo ssh ;;
        microsoft-ds|netbios-ssn)  echo smb ;;
        ftp)                       echo ftp ;;
        smtp*|submission)          echo smtp ;;
        domain)                    echo dns ;;
        ms-wbt-server)             echo rdp ;;
        mysql)                     echo mysql ;;
        ms-sql*)                   echo mssql ;;
        ldap*)                     echo ldap ;;
        nfs|rpcbind)               echo nfs ;;
        vnc*)                      echo vnc ;;
        telnet)                    echo telnet ;;
        *) (( hit )) || echo other ;;
    esac
}

run_followup() {
    local label="$1"
    local suffix="$2"
    local scripts="$3"
    local data="$4"

    local proto ports
    local -a hosts cmd

    for proto in tcp udp; do
        ports="$(awk -v p="$proto" '$3 == p {print $2}' <<< "$data" |
            sort -un | paste -sd,)"

        [[ -n "$ports" ]] || continue

        if [[ "$proto" == "udp" && $EUID -ne 0 ]]; then
            notice "UDP follow-up requires root. Skipping."
            continue
        fi

        mapfile -t hosts < <(
            awk -v p="$proto" '$3 == p {print $1}' <<< "$data" |
            sort -u
        )

        cmd=(nmap -Pn -sV -T4)

        [[ "$proto" == "udp" ]] && cmd+=(-sU)

        cmd+=(--script "$scripts" -p "$ports" "${hosts[@]}")

        HOSTCOUNT=${#hosts[@]}

        run_step "$label" "$suffix" "${cmd[@]}"
    done
}

followup_loop() {
    local found host port proto svc cat key pick part names
    local -a keys picks
    local -A data

    while true; do
        found="$(found_services)"

        if [[ -z "$found" ]]; then
            notice "No open ports were recorded. No follow-up scans available."
            return
        fi

        data=()

        local all_lines=""

        while read -r host port proto svc; do
            [[ -n "$host" ]] || continue

            all_lines+="$host $port $proto"$'\n'

            for cat in $(categories_for "$port" "$proto" "$svc"); do
                data[$cat]+="$host $port $proto"$'\n'
            done
        done <<< "$found"

        banner "Additional Service Information"

        echo "The scan discovered services that can be examined further."
        echo

        keys=()
        local n=0

        for key in "${FU_ORDER[@]}"; do
            [[ -n "${data[$key]:-}" ]] || continue

            n=$((n + 1))
            keys+=("$key")

            names="$(awk 'NF {print $1 ":" $2}' <<< "${data[$key]}" |
                sort -u | head -4 | paste -sd' ')"

            printf '  %2d) %-43s %s\n' "$n" "${FU_DESC[$key]}" "$names"
        done

        echo
        echo "  V) Vulnerability checks on discovered open ports"
        echo "  C) Custom NSE scripts"
        echo "  0) Finish"
        echo

        pick="$(ask "Select follow-up scans" "0")"
        pick="${pick//[[:space:]]/}"

        [[ "$pick" == "0" ]] && return

        IFS=',' read -ra picks <<< "${pick,,}"

        for part in "${picks[@]}"; do
            if [[ "$part" == "v" ]]; then
                run_followup "Vulnerability follow-up" "fu_vuln" "vuln" "$all_lines"

            elif [[ "$part" == "c" ]]; then
                names="$(ask "Enter NSE script names" "default,safe")"

                if [[ "$names" =~ ^[A-Za-z0-9*][A-Za-z0-9*_,.-]*$ ]]; then
                    run_followup "Custom NSE: $names" "fu_custom" "$names" "$all_lines"
                else
                    error "Invalid script list."
                fi

            elif [[ "$part" =~ ^[0-9]+$ ]] &&
                 (( 10#$part >= 1 && 10#$part <= ${#keys[@]} )); then

                key="${keys[10#$part - 1]}"

                if [[ -z "${DONE_FOLLOWUP[$key]:-}" ]]; then
                    choose_scripts "${FU_SCRIPTS[$key]}"
                    run_followup "${FU_DESC[$key]}" "fu_$key" \
                        "$NSE" "${data[$key]}"

                    [[ -n "$LAST_OUTFILE" ]] && DONE_FOLLOWUP[$key]=1
                else
                    notice "That follow-up has already been completed."
                fi

            else
                notice "Ignoring invalid selection: $part"
            fi
        done
    done
}

# ============================================================
# SAVED SCAN VIEWER
# ============================================================

if [[ "${1:-}" == "view" ]]; then
    [[ -n "${2:-}" && -r "${2:-}" ]] ||
        die "Usage: packapunch view <saved_scan.txt>"

    choose_view
    show_view "$2"
    review_output "$2"
    exit 0
fi

# ============================================================
# PREFLIGHT
# ============================================================

command -v nmap >/dev/null 2>&1 ||
    die "Nmap is not installed. Install it with: sudo apt install nmap"

command -v ip >/dev/null 2>&1 ||
    die "The ip command is missing. Install iproute2."

trap 'echo; error "Interrupted."; exit 130' INT

umask 077

mkdir -p "$SESSION_DIR" ||
    die "Cannot create output directory."

# ============================================================
# START
# ============================================================

clear 2>/dev/null || true

banner "PackAPunch"
color "$GRAY" "  Automated Network Information Scanner"
color "$GRAY" "  Powered by Nmap"
echo

color "$YELLOW" "  Only scan networks and devices you own or have"
color "$YELLOW" "  explicit authorization to assess."
echo

if ! confirm "Do you have authorization to scan this network?"; then
    error "Authorization not confirmed."
    rmdir "$SESSION_DIR" 2>/dev/null
    exit 1
fi

{
    echo "# PackAPunch session $TS"
    echo "# idx | label | command | outfile | status"
} > "$INDEX_FILE"

if [[ $EUID -ne 0 ]]; then
    notice "Running without root privileges. Some detection features may be limited."
else
    success "Running with root privileges."
fi

echo
color "$GRAY" "  Session: $SESSION_DIR"

# ============================================================
# NETWORK DETECTION
# ============================================================

banner "Network Detection"

DEFAULT_IFACE="$(ip route show default 2>/dev/null |
    awk '/default/ {print $5; exit}')"

DEFAULT_GW="$(ip route show default 2>/dev/null |
    awk '/default/ {print $3; exit}')"

CIDR=""

if [[ -n "$DEFAULT_IFACE" ]]; then
    CIDR="$(ip -o -f inet addr show "$DEFAULT_IFACE" 2>/dev/null |
        awk '{print $4; exit}')"
fi

printf '  %-20s %s\n' "Interface:" "${DEFAULT_IFACE:-Not detected}"
printf '  %-20s %s\n' "Gateway:" "${DEFAULT_GW:-Not detected}"
printf '  %-20s %s\n' "Local subnet:" "${CIDR:-Not detected}"

echo

if [[ -z "$CIDR" ]]; then
    notice "Automatic subnet detection failed."
    CIDR="$(ask "Enter target network (CIDR)" "192.168.1.0/24")"

elif ! confirm "Use detected subnet $CIDR?"; then
    CIDR="$(ask "Enter target network" "$CIDR")"
fi

valid_target "$CIDR" ||
    die "Invalid target: $CIDR"

if [[ "$CIDR" =~ ^[0-9.]+/([0-9]+)$ ]] &&
   (( BASH_REMATCH[1] < 16 )); then

    notice "This is a large network range."

    confirm "Continue?" ||
        die "Scan cancelled."
fi

TARGET="$CIDR"
HOSTCOUNT="$(count_hosts "$TARGET")"

success "Target selected: $TARGET"

# ============================================================
# INFORMATION SELECTION
# ============================================================

choose_view

if [[ "$VIEW" == "a" ]]; then
    choose_scripts "default,vuln"
elif [[ "$VIEW" != "r" ]] && has_selection 6; then
    choose_scripts "default"
    has_selection 7 && [[ ",$NSE," != *,vuln,* ]] && NSE+=",vuln"
    has_selection 3 || choose_ports
elif [[ "$VIEW" != "r" ]] && has_selection 7; then
    NSE="vuln"
    has_selection 3 || choose_ports
fi

build_scan_flags

# Determine whether a port scan is required.
PORT_SCAN=0

if ((${#SCAN_FLAGS[@]})); then
    PORT_SCAN=1
fi

echo
banner "Scan Summary"

echo "  Target:       $TARGET"
echo "  Addresses:    $HOSTCOUNT"
echo "  Information:  $VIEW"
echo

if (( PORT_SCAN )); then
    printf '  Nmap options:'
    printf ' %q' "${SCAN_FLAGS[@]}"
    echo
else
    echo "  Nmap options: Host discovery only"
fi

echo

# ============================================================
# ESTIMATED TIME
# ============================================================

banner "Estimated Scan Time"

DISC_EST="$(estimate "-sn" "$HOSTCOUNT")"

printf '  %-30s %s\n' "Network discovery:" "$(time_range "$DISC_EST")"

TOTAL="$DISC_EST"

if (( PORT_SCAN )); then
    SCAN_EST="$(estimate "${SCAN_FLAGS[*]}" "$HOSTCOUNT")"

    printf '  %-30s %s\n' "Information scan:" "$(time_range "$SCAN_EST")"

    TOTAL=$((TOTAL + SCAN_EST))
fi

echo
color "$GREEN" "  Estimated total: $(time_range "$TOTAL")"
echo

confirm "Start scanning $TARGET?" ||
    die "Scan cancelled."

# ============================================================
# HOST DISCOVERY
# ============================================================

banner "Discovering Network Devices"

HOST_DISCOVERY_FILE="${SESSION_DIR}/live_hosts.txt"

run_step "Network discovery" "discovery" \
    nmap -sn -T4 "$TARGET"

if [[ -z "$LAST_OUTFILE" ]]; then
    die "Host discovery was skipped."
fi

DISCOVERY_OUTFILE="$LAST_OUTFILE"

awk '/^Host: / && /Status: Up/ {print $2}' \
    "${DISCOVERY_OUTFILE%.txt}.gnmap" \
    > "$HOST_DISCOVERY_FILE" 2>/dev/null

if [[ -s "$HOST_DISCOVERY_FILE" ]]; then
    HOSTCOUNT="$(wc -l < "$HOST_DISCOVERY_FILE" | tr -d ' ')"

    TARGET_ARGS=(-iL "$HOST_DISCOVERY_FILE")

    success "Discovered $HOSTCOUNT live device(s)."

else
    notice "No live devices were identified through host discovery."

    if (( PORT_SCAN )); then
        if confirm "Scan the entire target range anyway?"; then
            TARGET_ARGS=("$TARGET")
            HOSTCOUNT="$(count_hosts "$TARGET")"
        else
            die "No targets selected."
        fi
    else
        notice "No devices to examine."
        exit 0
    fi
fi

echo
sed 's/^/    /' "$HOST_DISCOVERY_FILE" 2>/dev/null
if has_selection 5 || has_selection 8; then
    show_view "$DISCOVERY_OUTFILE"
fi

# ============================================================
# INFORMATION SCAN
# ============================================================

if (( PORT_SCAN )); then

    banner "Collecting Requested Information"

    run_step "Information scan" "information" \
        nmap "${SCAN_FLAGS[@]}" "${TARGET_ARGS[@]}"

else
    success "No port scan required for the selected information."
fi

# ============================================================
# FOLLOW-UP SCANS
# ============================================================

if ((${#GFILES[@]})); then
    followup_loop
fi

# ============================================================
# COMPLETION
# ============================================================

banner "Scan Complete"

success "PackAPunch finished."

echo
echo "  Results directory:"
echo "  $SESSION_DIR"
echo
echo "  Session index:"
echo "  $INDEX_FILE"
echo
echo "  Live hosts:"
echo "  $HOST_DISCOVERY_FILE"
echo

color "$BLUE" "  Saved scan files:"

find "$SESSION_DIR" -maxdepth 1 -type f \
    ! -name "00_index.txt" \
    -printf '    %f\n' 2>/dev/null

echo
color "$GREEN" "  All operations completed."
echo
