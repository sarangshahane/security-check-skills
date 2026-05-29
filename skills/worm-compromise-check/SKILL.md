---
name: worm-compromise-check
description: Run a read-only forensic scan on a developer machine (macOS or Windows) to detect Shai-Hulud-style npm/JS supply-chain worm compromise. Hunts for known IOC signatures, the worm's runtime artifacts (`~/.node_modules/`, axios + socket.io-client combo, `node -e` processes), persistence mechanisms (LaunchAgents, scheduled tasks, shell rc tampering), infected git repos, and the Claude / shell session that triggered the trigger. Produces a Markdown report with a personalised credentials-rotation checklist. Use when a user says "check my laptop for the worm", "scan for compromise", "did I get hit by the npm worm", "check for shai-hulud", "supply-chain malware check", or after an org-wide force-push attack.
---

# worm-compromise-check

A read-only forensic scan that detects whether a developer machine has been compromised by the Shai-Hulud-style npm/JS supply-chain worm (or any variant that uses the same IOCs).

## When to invoke

Triggers:
- "Check my laptop for the worm"
- "Did I get hit by the npm worm?"
- "Scan my system for compromise"
- "Shai-Hulud check"
- "Did I get infected?"
- After any org-wide force-push incident
- Quarterly hygiene check

## How it works

1. Detects OS (macOS vs Windows)
2. Dispatches to the appropriate scan script (`scripts/scan-macos.sh` or `scripts/scan-windows.ps1`)
3. Scan runs 12 sections of checks (see below) — fully read-only, no network calls
4. Generates a Markdown report saved to the user's home directory
5. Prints summary + credentials-rotation checklist to chat

## Sections covered

1. **IOC signature scan** — searches dev directories for known worm signature strings (`global['!']='9-4659'`, `_$_1e42`, `_$_ac0e`, etc.) and the `config.bat` dropper
2. **Worm runtime artifact check** — looks for `~/.node_modules/` with axios + socket.io-client (the worm's runtime cache)
3. **Process inspection** — hunts for `node -e <obfuscated payload>` processes (the worm's execution form)
4. **Persistence checks** — LaunchAgents, LaunchDaemons, cron, login items (macOS); registry Run keys, Scheduled Tasks, Startup folder (Windows); shell rc files (both)
5. **SSH integrity** — checks `~/.ssh/` for unauthorized modifications
6. **Network indicator check** — active outbound connections from node processes
7. **Recent file activity** — files created in home dir within last N days (default 30; overridable)
8. **Local git repo state** — checks all local clones against the known-malicious SHA list and `git grep`s for worm signatures
9. **IDE-extension exposure check** — flags running Tailwind/PostCSS extensions (most common execution vector)
10. **Trigger trace (forensics)** — when execution evidence is found, derives the worm's start time from `ps etime` and scans Claude session JSONLs + shell history around that time to identify the triggering action
11. **Credentials-to-rotate list** — personalised checklist with rotation URLs based on what the scan found
12. **Final report** — colour-coded summary, action list, all-clear or remediation steps

## Configuration

- `--days N` — for the recent-file-activity check window (default 30)
- `--remediate` — opt-in cleanup flag (prompts before each destructive action)
- Editable signature / known-SHA files at `scripts/signatures.txt` and `scripts/known-shas.txt`

## Privacy & safety

- ❌ No network calls
- ❌ No machine identity (hostname/username) in the report
- ❌ No reading of credential file contents — only mode/mtime checks
- ✅ Read-only by default

## Invocation flow

```
1. Detect OS via uname / $env:OS
2. Run: bash scripts/scan-macos.sh    (or)   pwsh scripts/scan-windows.ps1
3. Capture stdout (the Markdown report)
4. Save to ~/worm-check-report-<timestamp>.md
5. Echo the summary + rotation checklist to the user
6. If findings exist, ask whether to run --remediate
```
