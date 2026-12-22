# linux-auth-log-analyzer
Python security tool to parse /var/log/auth.log, track sudo/su usage, and flag privilege escalation attempts.
# Linux Authentication Log Analyzer

A lightweight Python security tool that parses `/var/log/auth.log` in **read-only mode** (preserving forensic log integrity) to detect unauthorized access attempts, account changes, and privilege escalation events.

## Features
- **Command Auditing:** Extracts timestamps, usernames, and executed commands from `sudo` logs using regular expressions (`re`).
- **Account Lifecycle Tracking:** Monitors `useradd` and `userdel` events to log newly created or removed users.
- **Password & Session Monitoring:** Tracks `passwd` updates and `su` user-switching events.
- **Privilege Escalation Alerts:** Flags failed `sudo` attempts (`NOT in sudoers`, `incorrect password`, `authentication failure`) with instant `ALERT!` warnings.
- **Automated Security Summary:** Tallies total `sudo` commands, failed `sudo` attempts, and failed `su` switches to warn analysts of potential brute-force or unauthorized escalation activity.

## Usage
```bash
sudo python3 auth_log_analyzer.py
```

## Sample Output
```text
--- Security Summary Report ---
Total sudo commands logged : 32
Failed sudo attempts       : 4
Failed su attempts         : 7
WARNING: Unauthorized privilege escalation or repeated su failures detected!
```

*Built as part of the Cyberium & TrusterLabs Python Fundamentals (XE105) training program.*
