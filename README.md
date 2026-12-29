# PackAPunch

> **⚠️ Authorization required:** Only scan networks and hosts you own or have explicit, written authorization to test. Unauthorized scanning may violate the Computer Fraud and Abuse Act (or your local equivalent) and other laws. The script requires you to confirm authorization before proceeding.

PackAPunch is an interactive Bash wrapper around `nmap` designed to simplify network reconnaissance. It automatically detects your local network configuration, provides 14 selectable scanning stages, estimates scan duration, filters results, and recommends targeted follow-up scans based on discovered services.

Named after the Zombies Gobblegum, PackAPunch is built to progressively enhance your network reconnaissance workflow.

## Features

- **Network auto-detection:** Automatically identifies your default network interface, gateway, and local IPv4 subnet using `iproute2`.
- **Manual target selection:** Override the detected subnet and specify another valid IPv4/IPv6 address, hostname, CIDR range, or IP range.
- **14 scanning stages:** Choose individual scan types, combine multiple stages, or select `all` for an automated reconnaissance workflow.
- **Scan-time estimates:** Displays estimated durations before scanning, including a total estimate for the selected stages.
- **Live-host chaining:** Hosts discovered during the initial ping sweep are automatically passed to subsequent scans.
- **Exact command previews:** Displays the complete Nmap command before execution for transparency and educational purposes.
- **Interactive confirmation:** Individual stages require confirmation before running.
- **Automatic scan mode:** Selecting `all` performs host discovery followed by a combined scan without individual stage confirmations.
- **Selectable output filtering:** Choose which information to display, including ports, service versions, OS information, MAC addresses, NSE results, vulnerabilities, and host status.
- **Custom grep filtering:** Search scan results using your own regular expressions.
- **Raw output mode:** Display complete Nmap output directly in the terminal.
- **Saved scan viewing:** Re-filter previously saved results without running another scan using the `view` command.
- **Service-based follow-up scans:** Automatically identifies discovered services and suggests targeted NSE scripts.
- **Custom NSE scans:** Run your own Nmap scripts against discovered open ports.
- **Vulnerability scanning:** Offers follow-up vulnerability script scans against discovered open ports.
- **Indexed session output:** Each session receives a timestamped directory containing scan output, grepable Nmap results, and an index correlating commands with their output files.
- **Temporary storage:** Results are saved under `/tmp` by default and are cleared on reboot.
- **Optional persistent storage:** Change the output directory using the `PACKAPUNCH_OUTDIR` environment variable.

## Scan Stages

PackAPunch includes 14 selectable scanning stages.

| Stage | Scan | Nmap flags |
|---|---|---|
| 1 | Host discovery (ping sweep) | `-sn` |
| 2 | Fast port scan (top 100) | `-T4 --top-ports 100` |
| 3 | Service/version detection | `-sV -T4` |
| 4 | OS detection | `-O -T4` |
| 5 | Full TCP port scan | `-p- -T4` |
| 6 | Default NSE script scan | `-sC -T4` |
| 7 | Service + default scripts | `-sV -sC -T4` |
| 8 | Service + default scripts, all ports | `-sV -sC -p- -T4` |
| 9 | Aggressive scan | `-A -T4` |
| 10 | Aggressive scan, all ports | `-A -p- -T4` |
| 11 | Full reconnaissance | `-sS -sV -sC -O -p- -T4` |
| 12 | UDP scan (top 50) | `-sU --top-ports 50 -T4` |
| 13 | Vulnerability scripts | `-sV --script vuln -T4` |
| 14 | Custom flags | User-defined |

You can select individual stages, ranges, or multiple stages together.

Examples:

```bash
1,2,7
```

```bash
1-4
```

```bash
1-4,9,13
```

Or select:

```bash
all
```

The `all` option performs host discovery followed by one combined scan using:

```bash
-sV -sC -p- -T4
```

OS detection (`-O`) is automatically added when running as root.

## Follow-Up Scans

After the initial scans, PackAPunch analyzes discovered open ports and services to recommend additional targeted scans.

Supported service categories include:

- HTTP / HTTPS
- TLS / SSL
- SSH
- SMB
- FTP
- SMTP
- DNS
- RDP
- MySQL
- Microsoft SQL Server
- LDAP
- NFS / RPC
- VNC
- Telnet
- SNMP
- Other services

Each category has associated NSE scripts.

Examples include:

| Service | Example NSE scripts |
|---|---|
| HTTP | `http-title`, `http-headers`, `http-enum` |
| TLS | `ssl-cert`, `ssl-enum-ciphers` |
| SSH | `ssh2-enum-algos`, `ssh-hostkey` |
| SMB | `smb-os-discovery`, `smb-enum-shares` |
| FTP | `ftp-anon`, `ftp-syst` |
| DNS | `dns-recursion`, `dns-nsid` |

Additional options include vulnerability scripts against all discovered open ports and custom NSE script selections.

## Requirements

- Bash
- Nmap
- Linux
- `iproute2` (`ip` command)
- Standard utilities: `awk`, `grep`, `sort`, `paste`, `column`, `tee`, `sed`, and others.

Install Nmap and the networking utilities on Debian/Ubuntu:

```bash
sudo apt update
sudo apt install nmap iproute2
```

**Root privileges are recommended** for full functionality.

Some scans require root, including OS detection, UDP scanning, and certain SYN scan operations. Without root, restricted stages are skipped or Nmap uses TCP connect scanning where applicable.

## Installation

Clone the repository:

```bash
git clone https://github.com/Dr-Fractures/PackAPunch.git
cd PackAPunch
```

Make the installer executable:

```bash
chmod +x install.sh
```

Run the installer:

```bash
sudo ./install.sh
```

The installer creates a system-wide symlink:

```text
/usr/local/bin/packapunch
```

You can now run PackAPunch from anywhere:

```bash
sudo packapunch
```

## Usage

Start an interactive reconnaissance session:

```bash
sudo packapunch
```

Follow the prompts to:

1. Confirm authorization.
2. Review your detected network configuration.
3. Select your target subnet.
4. Choose scanning stages.
5. Review estimated scan durations.
6. Select your preferred output format.
7. Confirm and execute scans.
8. Review discovered services and select follow-up scans.

### View Previously Saved Scans

You can re-filter an existing scan without performing another Nmap scan:

```bash
sudo packapunch view /tmp/packapunch_scans/session_TIMESTAMP/02_fast_port_scan.txt
```

### Custom Output Directory

By default, scan results are stored under `/tmp/packapunch_scans/`.

To save results somewhere else:

```bash
sudo PACKAPUNCH_OUTDIR=/path/to/scans packapunch
```

For example:

```bash
sudo PACKAPUNCH_OUTDIR=/home/user/scans packapunch
```

## Output Structure

Each reconnaissance session creates its own timestamped directory.

Example:

```text
/tmp/packapunch_scans/
└── session_20261229_091500/
    ├── 00_index.txt
    ├── 01_host_discovery.txt
    ├── 01_host_discovery.gnmap
    ├── 02_all_combined.txt
    ├── 02_all_combined.gnmap
    └── live_hosts.txt
```

Actual filenames depend on the stages selected.

| File | Purpose |
|---|---|
| `00_index.txt` | Records scan steps, commands, output paths, and exit statuses. |
| `*_*.txt` | Full saved Nmap output and session metadata. |
| `*_*.gnmap` | Grepable Nmap output used to identify discovered services and suggest follow-ups. |
| `live_hosts.txt` | Hosts discovered during the initial ping sweep. |

Results are stored with restrictive permissions using `umask 077`.

## Update

Navigate to your cloned repository:

```bash
cd PackAPunch
```

Pull the latest version:

```bash
git pull
```

Restore executable permissions:

```bash
chmod +x packapunch.sh install.sh
```

Re-run the installer:

```bash
sudo ./install.sh
```

The installer updates the system-wide symlink to point to the latest script.

## Uninstall

Remove the installed command:

```bash
sudo rm -f /usr/local/bin/packapunch
```

This removes the system-wide command but leaves your repository and saved scan results untouched.

## Disclaimer

PackAPunch is intended for authorized network reconnaissance, security auditing, and educational purposes.

Only scan networks and hosts you own or have explicit authorization to test. You are responsible for ensuring that your use complies with applicable laws, regulations, and organizational policies.

## Related Tools

PackAPunch is part of a wireless/network reconnaissance toolkit alongside:

- `doubletap`
- `probe-hunter`
- `wifi-scan`
- `wifi-sniff`

These tools are designed to simplify common network reconnaissance workflows through interactive Bash interfaces and standard security utilities.
