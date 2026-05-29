# security-check-skills

Defensive security skills for [Claude Code](https://docs.claude.com/en/docs/claude-code). All scans are **read-only by default** and make **no network calls**.

## Included skills

### 🪱 worm-compromise-check

Read-only forensic scan that detects **Shai-Hulud-style npm/JS supply-chain worm** compromise on macOS or Windows.

It hunts for:

- **IOC signatures** in dev directories — the worm's version key (`global['!']='9-…'`), shuffle decoder, and `config.bat` dropper
- **Runtime artifacts** — the hidden `~/.node_modules/` directory with `axios` + `socket.io-client`
- **Live worm processes** — `node -e <obfuscated payload>` inline-eval processes
- **Persistence** — LaunchAgents, scheduled tasks, registry Run keys, shell rc tampering
- **SSH integrity**, **suspicious node network activity**, **recent file activity**
- **Infected git repos** — checks local clones against ~200 known-malicious SHAs and `git grep`s for worm signatures
- **IDE extension exposure** — flags Tailwind/PostCSS language-server processes (the worm's most common execution vector)
- **The trigger session** — when execution evidence is found, traces back to the Claude Code session and shell history that pulled the infected code

Outputs a Markdown report saved to `~/worm-check-report-<timestamp>.md` plus a personalised credentials-rotation checklist.

---

## Install

### One-click (recommended)

In any Claude Code session:

```
/plugin marketplace add sarangshahane/security-check-skills
/plugin install worm-compromise-check@security-check-skills
```

Then trigger the scan with:

> "Check my laptop for the worm"

…or any of: *"did I get hit by the npm worm"*, *"scan for shai-hulud"*, *"run worm-compromise-check"*.

### Manual install

If you'd rather not use the plugin marketplace:

```bash
git clone https://github.com/sarangshahane/security-check-skills.git
cp -R security-check-skills/skills/worm-compromise-check ~/.claude/skills/
```

The skill becomes available in your next Claude Code session.

### Run the script directly (no Claude needed)

**macOS**

```bash
bash ~/.claude/skills/worm-compromise-check/scripts/scan-macos.sh
```

**Windows (PowerShell)**

```powershell
powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\.claude\skills\worm-compromise-check\scripts\scan-windows.ps1"
```

Optional flags: `--days N` (macOS) / `-Days N` (Windows) — recent-file-activity window (default 30).

---

## Remediation (opt-in)

If the scan finds something, run the matching remediation script. It prompts before each destructive action:

**macOS**

```bash
bash ~/.claude/skills/worm-compromise-check/scripts/remediate-macos.sh
```

**Windows**

```powershell
powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\.claude\skills\worm-compromise-check\scripts\remediate-windows.ps1"
```

The remediation does only three things — each behind a `[y/N]` prompt:

1. Kill running worm processes
2. Delete `~/.node_modules/` (the worm's runtime cache)
3. Print the credentials-rotation reminder

It does **not** rotate credentials for you — those must be done manually from a clean device using the URLs in the report.

---

## Privacy & safety

- ❌ No network calls
- ❌ No machine identity (hostname / username) in the report
- ❌ No reading of credential file contents — only mode/mtime checks
- ✅ Read-only by default; remediation is fully opt-in and confirms each action

---

## Updating IOC lists

Two data files drive the scanner — append new lines as new worm variants emerge:

- `skills/worm-compromise-check/scripts/signatures.txt` — IOC regex patterns
- `skills/worm-compromise-check/scripts/known-shas.txt` — known-malicious commit SHAs

Both files have format notes at the top. New entries take effect on the next scan — no rebuild needed.

PRs welcome to expand coverage as new variants surface.

---

## Repository layout

```
security-check-skills/
├── .claude-plugin/
│   ├── marketplace.json        # marketplace + plugin manifest (one-click install)
│   └── plugin.json             # plugin metadata
├── skills/
│   └── worm-compromise-check/
│       ├── SKILL.md
│       ├── README.md
│       └── scripts/
│           ├── scan-macos.sh
│           ├── scan-windows.ps1
│           ├── remediate-macos.sh
│           ├── remediate-windows.ps1
│           ├── signatures.txt
│           └── known-shas.txt
├── README.md
└── LICENSE
```

---

## License

MIT — see [LICENSE](./LICENSE).
