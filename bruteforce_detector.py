#!/usr/bin/env python3
"""
SSH Brute-Force Detector
=========================
A defensive (blue-team) tool that parses OpenSSH authentication logs and:

  1. Flags source IPs showing brute-force behaviour
     (many failed logins inside a short time window).
  2. Highlights repeated failures FOLLOWED BY a successful login
     from the same IP — a possible account compromise.

The tool only reads logs and reports findings. It does not perform
any attack, exploitation, or network activity.

Author: Asher Khan
License: MIT
"""

import argparse
import json
import re
import sys
from collections import defaultdict
from datetime import datetime

# --- Patterns for common OpenSSH auth.log / secure log lines ---
_TS = r"(?P<month>\w{3})\s+(?P<day>\d+)\s+(?P<time>\d{2}:\d{2}:\d{2})"
_IP = r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"

FAILED_RE = re.compile(
    rf"^{_TS}.*Failed password for (?:invalid user )?(?P<user>\S+) "
    rf"from {_IP} port (?P<port>\d+)"
)
ACCEPTED_RE = re.compile(
    rf"^{_TS}.*Accepted (?:password|publickey) for (?P<user>\S+) "
    rf"from {_IP} port (?P<port>\d+)"
)

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


def _parse_timestamp(month, day, time_str, year):
    """syslog timestamps have no year, so we supply one."""
    return datetime(year, MONTHS[month], int(day),
                    *(int(x) for x in time_str.split(":")))


def parse_log(path, year):
    """Read a log file and return a list of auth events."""
    events = []
    try:
        with open(path, "r", errors="ignore") as fh:
            for line in fh:
                for status, pattern in (("failed", FAILED_RE),
                                        ("accepted", ACCEPTED_RE)):
                    m = pattern.match(line)
                    if m:
                        events.append({
                            "ts": _parse_timestamp(
                                m["month"], m["day"], m["time"], year),
                            "ip": m["ip"],
                            "user": m["user"],
                            "status": status,
                        })
                        break
    except FileNotFoundError:
        sys.exit(f"[!] Log file not found: {path}")
    return events


def detect_bruteforce(events, threshold, window):
    """
    Sliding-window detection per source IP.
    An IP is flagged if it produces >= `threshold` failed logins
    within any `window`-second period.
    """
    by_ip = defaultdict(list)
    for ev in events:
        if ev["status"] == "failed":
            by_ip[ev["ip"]].append(ev)

    findings = []
    for ip, fails in by_ip.items():
        fails.sort(key=lambda e: e["ts"])
        times = [e["ts"] for e in fails]
        left = 0
        peak = 0
        for right in range(len(times)):
            while (times[right] - times[left]).total_seconds() > window:
                left += 1
            peak = max(peak, right - left + 1)
        if peak >= threshold:
            findings.append({
                "ip": ip,
                "failed_attempts": len(fails),
                "peak_in_window": peak,
                "first_seen": fails[0]["ts"].isoformat(sep=" "),
                "last_seen": fails[-1]["ts"].isoformat(sep=" "),
                "targeted_users": sorted({e["user"] for e in fails}),
            })
    findings.sort(key=lambda f: f["failed_attempts"], reverse=True)
    return findings


def detect_compromise(events, min_fails):
    """
    Flag IPs that produced at least `min_fails` failures and then a
    successful login afterwards — a possible successful brute-force.
    """
    by_ip = defaultdict(list)
    for ev in events:
        by_ip[ev["ip"]].append(ev)

    findings = []
    for ip, evs in by_ip.items():
        evs.sort(key=lambda e: e["ts"])
        fail_count = 0
        for ev in evs:
            if ev["status"] == "failed":
                fail_count += 1
            elif ev["status"] == "accepted" and fail_count >= min_fails:
                findings.append({
                    "ip": ip,
                    "user": ev["user"],
                    "failures_before_success": fail_count,
                    "success_time": ev["ts"].isoformat(sep=" "),
                })
                fail_count = 0  # reset after a success
    return findings


def print_report(events, bruteforce, compromise, threshold, window):
    line = "=" * 64
    print(line)
    print(" SSH BRUTE-FORCE DETECTION REPORT")
    print(line)
    print(f" Events parsed        : {len(events)}")
    print(f" Detection threshold  : {threshold} failures / {window}s window")
    print(line)

    if bruteforce:
        print(f"\n[!] {len(bruteforce)} source IP(s) flagged for brute-force activity:\n")
        for f in bruteforce:
            print(f"  Source IP        : {f['ip']}")
            print(f"  Failed attempts  : {f['failed_attempts']} "
                  f"(peak {f['peak_in_window']} within {window}s)")
            print(f"  Active window    : {f['first_seen']}  ->  {f['last_seen']}")
            print(f"  Targeted users   : {', '.join(f['targeted_users'])}")
            print("  " + "-" * 60)
    else:
        print("\n[OK] No brute-force activity detected.")

    if compromise:
        print(f"\n[!!] {len(compromise)} POSSIBLE COMPROMISE(S) "
              f"(failures followed by success):\n")
        for c in compromise:
            print(f"  Source IP        : {c['ip']}")
            print(f"  Account          : {c['user']}")
            print(f"  Failures before  : {c['failures_before_success']}")
            print(f"  Successful login : {c['success_time']}")
            print("  " + "-" * 60)
    else:
        print("\n[OK] No suspicious successful logins detected.")
    print()


def main():
    ap = argparse.ArgumentParser(
        description="Detect SSH brute-force attacks in OpenSSH auth logs.")
    ap.add_argument("logfile", help="Path to the auth log (e.g. /var/log/auth.log)")
    ap.add_argument("-t", "--threshold", type=int, default=5,
                    help="Failed logins within the window to flag an IP (default: 5)")
    ap.add_argument("-w", "--window", type=int, default=60,
                    help="Sliding window in seconds (default: 60)")
    ap.add_argument("-y", "--year", type=int, default=datetime.now().year,
                    help="Year for timestamps (syslog omits it; default: current year)")
    ap.add_argument("--min-fails-compromise", type=int, default=3,
                    help="Failures before a success to flag possible compromise (default: 3)")
    ap.add_argument("-j", "--json", metavar="FILE",
                    help="Also write findings to a JSON file")
    args = ap.parse_args()

    events = parse_log(args.logfile, args.year)
    bruteforce = detect_bruteforce(events, args.threshold, args.window)
    compromise = detect_compromise(events, args.min_fails_compromise)

    print_report(events, bruteforce, compromise, args.threshold, args.window)

    if args.json:
        with open(args.json, "w") as fh:
            json.dump({"brute_force": bruteforce,
                       "possible_compromise": compromise}, fh, indent=2)
        print(f"[i] Findings written to {args.json}")

    # Non-zero exit code if anything was flagged (useful in pipelines / cron)
    sys.exit(1 if (bruteforce or compromise) else 0)


if __name__ == "__main__":
    main()
