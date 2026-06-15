# SSH Brute-Force Detector

A lightweight, dependency-free **blue-team** tool that parses OpenSSH
authentication logs (`/var/log/auth.log`, `/var/log/secure`) and detects:

- **Brute-force activity** — source IPs producing many failed logins inside a short time window.
- **Possible account compromise** — IPs that failed repeatedly and then *succeeded*, which often indicates a guessed credential.

It is purely defensive: it only **reads logs and reports findings**. No scanning, exploitation, or network activity is performed.

---

## Why this project

Detecting credential-stuffing and brute-force attempts against SSH is one of
the most common day-one tasks in a SOC / blue-team role. This tool reproduces
the core detection logic that a SIEM correlation rule performs — sliding-window
failure counting per source IP and post-failure success correlation — in a
small, readable Python script you can run anywhere.

## Features

- Sliding-window detection per source IP (configurable threshold & window)
- "Failures followed by success" compromise detection
- Lists targeted usernames and the active attack window per IP
- Optional **JSON export** for piping into other tooling
- Returns a non-zero exit code when findings exist (usable in cron / CI pipelines)
- Standard library only — no `pip install` required

## Usage

```bash
# Basic run against the included sample log
python3 bruteforce_detector.py auth.log

# Against a real system log
sudo python3 bruteforce_detector.py /var/log/auth.log

# Tune sensitivity: flag 8+ failures within 30 seconds
python3 bruteforce_detector.py /var/log/auth.log --threshold 8 --window 30

# Export findings to JSON
python3 bruteforce_detector.py auth.log --json findings.json
```

### Options

| Flag | Description | Default |
|------|-------------|---------|
| `-t`, `--threshold` | Failed logins within the window to flag an IP | `5` |
| `-w`, `--window` | Sliding window in seconds | `60` |
| `-y`, `--year` | Year for timestamps (syslog omits it) | current year |
| `--min-fails-compromise` | Failures before a success to flag a possible compromise | `3` |
| `-j`, `--json` | Write findings to a JSON file | off |

## Sample output

```
================================================================
 SSH BRUTE-FORCE DETECTION REPORT
================================================================
 Events parsed        : 21
 Detection threshold  : 5 failures / 60s window
================================================================

[!] 1 source IP(s) flagged for brute-force activity:

  Source IP        : 192.168.56.101
  Failed attempts  : 10 (peak 10 within 60s)
  Active window    : 2026-03-10 22:41:03  ->  2026-03-10 22:41:24
  Targeted users   : admin, git, oracle, postgres, root, test, ubuntu
  ------------------------------------------------------------

[!!] 1 POSSIBLE COMPROMISE(S) (failures followed by success):

  Source IP        : 198.51.100.23
  Account          : backup
  Failures before  : 4
  Successful login : 2026-03-11 01:18:49
  ------------------------------------------------------------
```

## How the detection works

1. **Parsing** — each log line is matched with regular expressions for
   `Failed password` and `Accepted password/publickey` events, extracting the
   timestamp, username, and source IP.
2. **Brute-force** — failures are grouped per source IP and a two-pointer
   sliding window finds the peak number of failures in any `window`-second
   span. If that peak meets the threshold, the IP is flagged.
3. **Compromise** — events per IP are walked in time order; a successful login
   that arrives after enough prior failures is flagged as a possible
   successful brute-force.

## Possible extensions

- GeoIP enrichment of source IPs
- Auto-generate `fail2ban` / firewall block rules from findings
- Support for additional log formats (Windows Event Logs, web server logs)
- Output to a SIEM-friendly format (CEF / ECS JSON)

## License

MIT — see [LICENSE](LICENSE).

---

*Built as a hands-on security project. Sample logs are synthetic; all IPs use
documentation/reserved ranges (RFC 5737 / RFC 1918).*
