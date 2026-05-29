# worm-compromise-check

A Claude Code skill that runs a **read-only forensic scan** on a developer machine (macOS or Windows) to detect Shai-Hulud-style npm/JS supply-chain worm compromise.

## What it detects

- **Worm signature strings** in any JS/JSON/config file (e.g., `global['!']='9-4659'`, `_$_1e42`, `_$_ac0e`)
- **Worm runtime artifacts** — the hidden `~/.node_modules/` directory with `axios` + `socket.io-client` dependency combo
- **Live worm processes** — `node -e <obfuscated payload>` inline-eval processes
- **Persistence mechanisms** — LaunchAgents, scheduled tasks, registry Run keys, shell rc tampering
- **Infected git repos** — checks all local clones against ~200 known-malicious SHAs and `git grep`s for worm signatures
- **The trigger session** — when execution evidence is found, traces back to the Claude Code session and shell history that pulled the infected code

## How to invoke

In any Claude Code session, say one of:
- "Check my laptop for the worm"
- "Did I get hit by the npm worm?"
- "Run worm-compromise-check"
- "Scan for shai-hulud"

Claude detects your OS, runs the appropriate script, and shows you:
1. A summary in chat
2. A full Markdown report saved to `~/worm-check-report-<timestamp>.md`
3. A personalised credentials-rotation checklist if anything was found

## Manual invocation

You can also run the script directly without going through the skill:

### macOS
```bash
bash ~/.claude/skills/worm-compromise-check/scripts/scan-macos.sh
```

### Windows (PowerShell)
```powershell
powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\.claude\skills\worm-compromise-check\scripts\scan-windows.ps1"
```

### Optional flags
- `--days N` (macOS) / `-Days N` (Windows): how far back to look for recent file activity (default 30)

## Remediation (opt-in)

If the scan finds something, run the matching remediation script. It prompts for confirmation before each destructive action:

### macOS
```bash
bash ~/.claude/skills/worm-compromise-check/scripts/remediate-macos.sh
```

### Windows
```powershell
powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\.claude\skills\worm-compromise-check\scripts\remediate-windows.ps1"
```

The remediation does only three things — always with a `[y/N]` prompt:
1. Kill running worm processes
2. Delete `~/.node_modules/` (the worm's runtime cache)
3. Print the credentials-rotation reminder

It does **not** rotate credentials for you — those must be done manually from a clean device using the URLs in the report.

## Privacy

- No network calls
- No machine identity (hostname / username) in the report
- No reading of credential file contents — only mode/mtime checks
- Read-only by default

## Updating the IOC lists

Two data files drive the scanner — append new entries as new worm variants emerge:

- `scripts/signatures.txt` — exact byte sequences to grep for
- `scripts/known-shas.txt` — known-malicious commit SHAs

Both files have comments at the top explaining the format. Adding a new line takes effect on the next scan.

## Files in this skill

```
worm-compromise-check/
├── SKILL.md                    # skill metadata
├── README.md                   # this file
└── scripts/
    ├── scan-macos.sh           # main read-only scan (macOS)
    ├── scan-windows.ps1        # main read-only scan (Windows)
    ├── remediate-macos.sh      # opt-in cleanup (macOS)
    ├── remediate-windows.ps1   # opt-in cleanup (Windows)
    ├── known-shas.txt          # known-malicious commit SHAs
    └── signatures.txt          # IOC string patterns
```

## Team distribution

To share with teammates, send them the entire `~/.claude/skills/worm-compromise-check/` folder. They drop it into the same location on their machine and the skill becomes available in their next Claude Code session.

Or, copy this folder into a shared repo and have teammates symlink/clone it to `~/.claude/skills/`.
