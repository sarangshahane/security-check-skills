#!/usr/bin/env bash
# worm-compromise-check / scan-macos.sh
# Read-only forensic scan for Shai-Hulud-style npm/JS supply-chain worm compromise.
# Outputs a Markdown report to stdout AND saves a copy to ~/worm-check-report-<ts>.md.

set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SIG_FILE="$SCRIPT_DIR/signatures.txt"
SHA_FILE="$SCRIPT_DIR/known-shas.txt"

# Optional --days N for recent file activity window
DAYS=30
while [[ $# -gt 0 ]]; do
  case "$1" in
    --days) DAYS="$2"; shift 2;;
    *) shift;;
  esac
done

TS=$(date +%Y%m%d-%H%M%S)
REPORT_FILE="$HOME/worm-check-report-$TS.md"

# Counters for final tally
RISK_HIGH=0
RISK_MED=0
RISK_LOW=0

# Findings accumulator (for rotation checklist)
FINDINGS=""

# Load signatures (skip blank/comment lines)
SIGNATURES=$(grep -vE '^\s*(#|$)' "$SIG_FILE" 2>/dev/null || true)
KNOWN_SHAS=$(grep -vE '^\s*(#|$)' "$SHA_FILE" 2>/dev/null || true)

# Combine signatures into a single grep alternation pattern (egrep -F-style)
SIG_GREP_PATTERN=$(echo "$SIGNATURES" | tr '\n' '|' | sed 's/|$//')

# ─── Output helpers ───────────────────────────────────────────────────────────
out()    { echo "$@" | tee -a "$REPORT_FILE"; }
header() { out ""; out "## $1"; out ""; }
pass()   { out "- ✅ $1"; }
warn()   { out "- ⚠️ $1"; RISK_LOW=$((RISK_LOW+1)); }
fail()   { out "- 🚨 $1"; RISK_HIGH=$((RISK_HIGH+1)); FINDINGS="${FINDINGS}|$2"; }
info()   { out "- $1"; }
note()   { out "  > $1"; }

# ─── Report header ────────────────────────────────────────────────────────────
: > "$REPORT_FILE"
out "# Worm Compromise Check — Report"
out ""
out "_Generated $(date -u +%Y-%m-%dT%H:%M:%SZ) (UTC). Read-only scan. No machine identity recorded._"
out ""

# ─── Section 1: IOC signature scan in dev directories ─────────────────────────
header "1. IOC signature scan in dev directories"
DEV_DIRS=()
for cand in "$HOME/Sites" "$HOME/Projects" "$HOME/Code" "$HOME/Documents/GitHub" "$HOME/Documents" "$HOME/Desktop" "$HOME/Local Sites"; do
  [ -d "$cand" ] && DEV_DIRS+=("$cand")
done

if [ ${#DEV_DIRS[@]} -eq 0 ]; then
  warn "No standard dev directories detected (Sites/Projects/Code/etc.)"
else
  SIG_HITS=""
  for d in "${DEV_DIRS[@]}"; do
    out ""
    out "Scanning: \`$d\`"
    hits=$(grep -rlE "$SIG_GREP_PATTERN" "$d" 2>/dev/null \
      --include="*.js" --include="*.json" --include="*.ts" --include="*.cjs" --include="*.mjs" --include="*.bat" --include=".gitignore" 2>/dev/null | head -50 || true)
    if [ -n "$hits" ]; then
      SIG_HITS="${SIG_HITS}\n${hits}"
      while IFS= read -r f; do
        fail "Signature match: \`$f\`" "worm-signature-in-files"
      done <<< "$hits"
    fi
  done
  [ -z "$SIG_HITS" ] && pass "No worm signature found in any dev directory."
fi

# ─── Section 2: Worm runtime artifact check (~/.node_modules) ─────────────────
header "2. Worm runtime artifact check"
if [ -d "$HOME/.node_modules" ]; then
  fail "\`~/.node_modules/\` exists (very unusual location — worm runtime cache)" "node-modules-runtime"
  pkgjson="$HOME/.node_modules/package.json"
  if [ -f "$pkgjson" ]; then
    deps=$(cat "$pkgjson" 2>/dev/null | tr -d '\n' || true)
    if echo "$deps" | grep -q '"axios"' && echo "$deps" | grep -q '"socket.io-client"'; then
      fail "Contains \`axios\` + \`socket.io-client\` (worm exfil + C2 combo)" "worm-c2-deps"
    fi
    note "package.json contents: $(cat "$pkgjson" 2>/dev/null | tr '\n' ' ')"
  fi
  note "Recommend deletion via the \`--remediate\` flag or \`rm -rf ~/.node_modules\`"
else
  pass "\`~/.node_modules/\` does not exist."
fi

# Hunt for other hidden node_modules dirs in home (non-project, suspicious)
hidden_nm=$(find "$HOME" -maxdepth 3 -type d -name "node_modules" -path "*/.*/*" 2>/dev/null | head -10 || true)
if [ -n "$hidden_nm" ]; then
  warn "Found hidden node_modules dir(s):"
  echo "$hidden_nm" | while IFS= read -r d; do note "$d"; done
fi

# ─── Section 3: Process inspection ────────────────────────────────────────────
header "3. Running process inspection"
# Hunt for node -e (inline-eval) — the worm's execution form
node_e=$(ps -eo pid,etime,command 2>/dev/null | grep "node -e " | grep -v grep || true)
if [ -n "$node_e" ]; then
  fail "Found \`node -e\` (inline-eval) process(es) — primary worm execution form:" "live-worm-process"
  echo "$node_e" | head -5 | while IFS= read -r line; do
    pid=$(echo "$line" | awk '{print $1}')
    note "PID $pid: $(echo "$line" | cut -c1-200)..."
  done
else
  pass "No \`node -e\` inline-eval processes running."
fi

# Hunt for processes matching worm signatures
sig_proc=$(ps -eo pid,etime,command 2>/dev/null | grep -E "$SIG_GREP_PATTERN" | grep -v grep || true)
if [ -n "$sig_proc" ]; then
  fail "Process(es) with worm signature in command line:" "live-worm-process"
  echo "$sig_proc" | head -5 | while IFS= read -r l; do note "$(echo "$l" | cut -c1-180)"; done
else
  pass "No processes match worm signatures."
fi

# ─── Section 4: Persistence checks ────────────────────────────────────────────
header "4. Persistence checks"

# LaunchAgents/Daemons modified in the last $DAYS days
recent_la=$(find "$HOME/Library/LaunchAgents" /Library/LaunchAgents /Library/LaunchDaemons -type f -name "*.plist" -mtime -$DAYS 2>/dev/null | head -20 || true)
if [ -n "$recent_la" ]; then
  warn "LaunchAgent/Daemon plists modified in last $DAYS days (review each):"
  echo "$recent_la" | while IFS= read -r f; do note "$f"; done
else
  pass "No LaunchAgent/Daemon plists modified in last $DAYS days."
fi

# Scan ALL LaunchAgents for suspicious content (regardless of date)
susp_la=""
for plist in "$HOME/Library/LaunchAgents"/*.plist /Library/LaunchAgents/*.plist /Library/LaunchDaemons/*.plist; do
  [ -f "$plist" ] || continue
  if grep -lE "node -e|global\[|_\\\$_|atob\(|curl.*\| *sh|wget.*\| *sh|config\.bat" "$plist" >/dev/null 2>&1; then
    susp_la="${susp_la}\n${plist}"
  fi
done
if [ -n "$susp_la" ]; then
  fail "Suspicious content inside LaunchAgent plist(s):" "persistence-launch-agent"
  echo -e "$susp_la" | grep -v '^$' | while IFS= read -r f; do note "$f"; done
else
  pass "No suspicious content in any LaunchAgent plist."
fi

# crontab
if crontab -l >/dev/null 2>&1; then
  ct=$(crontab -l 2>/dev/null)
  if echo "$ct" | grep -qE "node -e|curl.*\| *sh|wget.*\| *sh|atob"; then
    fail "Suspicious entry in user crontab" "persistence-cron"
    echo "$ct" | head -10 | while IFS= read -r l; do note "$l"; done
  else
    pass "User crontab present but no suspicious entries."
  fi
else
  pass "No user crontab."
fi

# Shell rc files
for rc in "$HOME/.zshrc" "$HOME/.zshenv" "$HOME/.zprofile" "$HOME/.bashrc" "$HOME/.bash_profile" "$HOME/.profile"; do
  [ -f "$rc" ] || continue
  if grep -nE "curl.*\| *(bash|sh)|wget.*\| *(bash|sh)|eval.*\b(atob|base64)\b|node -e|global\['|_\\\$_|invoke-expression" "$rc" >/dev/null 2>&1; then
    fail "Suspicious content in \`$rc\`" "persistence-shell-rc"
  fi
done
pass "Shell rc files scanned."

# Login items
login_items=$(osascript -e 'tell application "System Events" to get the name of every login item' 2>/dev/null || true)
if [ -n "$login_items" ]; then
  info "Login items: $login_items"
  note "Review the list above for anything you didn't add yourself."
fi

# ─── Section 5: SSH integrity ─────────────────────────────────────────────────
header "5. SSH integrity"
if [ -d "$HOME/.ssh" ]; then
  ssh_perms=$(stat -f "%Sp %Sm %N" "$HOME/.ssh"/* 2>/dev/null || true)
  out "\`~/.ssh/\` contents:"
  echo "$ssh_perms" | while IFS= read -r l; do note "$l"; done

  # Check authorized_keys for unexpected entries
  if [ -f "$HOME/.ssh/authorized_keys" ]; then
    n_keys=$(grep -cE "^ssh-" "$HOME/.ssh/authorized_keys" 2>/dev/null || echo 0)
    info "authorized_keys: $n_keys public key(s) authorized for inbound SSH."
    note "Verify each one is yours."
  fi

  # Check for any key recently modified
  recent_keys=$(find "$HOME/.ssh" -type f -mtime -$DAYS 2>/dev/null || true)
  if [ -n "$recent_keys" ]; then
    warn "SSH file(s) modified in last $DAYS days — investigate:"
    echo "$recent_keys" | while IFS= read -r f; do note "$f"; done
  fi
else
  info "No \`~/.ssh/\` directory."
fi

# ─── Section 6: Network indicators ────────────────────────────────────────────
header "6. Active outbound network connections by node processes"
node_net=$(lsof -i -n -P 2>/dev/null | grep ESTABLISHED | grep -i node | head -10 || true)
if [ -n "$node_net" ]; then
  warn "Node process(es) with active outbound connections (review each):"
  echo "$node_net" | while IFS= read -r l; do note "$(echo "$l" | cut -c1-200)"; done
  note "Legitimate: IDE helpers, MCP servers, Cursor/VS Code extensions."
else
  pass "No node processes with active outbound connections."
fi

# ─── Section 7: Recent file activity ──────────────────────────────────────────
header "7. Recent file activity (last $DAYS days in home dir)"
recent=$(find "$HOME" -maxdepth 3 -type f -mtime -$DAYS 2>/dev/null \
  ! -path "*/Library/*" ! -path "*/.cache/*" ! -path "*/node_modules/*" \
  ! -path "*/.npm/*" ! -path "*/.cursor/*" ! -path "*/.claude/*" \
  ! -path "*/Downloads/*" ! -path "*/Local*Sites*" ! -path "*/.git/*" \
  ! -name ".DS_Store" 2>/dev/null | head -30 || true)
if [ -n "$recent" ]; then
  info "Recently modified files in home dir (top 30):"
  echo "$recent" | while IFS= read -r f; do note "$f"; done
fi

# Check ~/.node_modules creation date (worm artifact)
if [ -d "$HOME/.node_modules" ]; then
  nm_date=$(stat -f "%Sm" "$HOME/.node_modules" 2>/dev/null || echo unknown)
  fail "\`~/.node_modules/\` was created on: $nm_date" "worm-runtime-dir"
fi

# ─── Section 8: Local git repos — check against known malicious SHAs ──────────
header "8. Local git repos — SHA & signature check"
sha_pattern=$(echo "$KNOWN_SHAS" | grep -E "^[0-9a-f]{7,40}$" | tr '\n' '|' | sed 's/|$//')

# Find git repos in dev dirs (max depth 4 to keep it fast)
git_repos=$(find "${DEV_DIRS[@]}" -maxdepth 4 -type d -name ".git" 2>/dev/null | head -50 || true)
if [ -z "$git_repos" ]; then
  info "No git repos found in standard dev directories."
else
  repo_count=$(echo "$git_repos" | wc -l | tr -d ' ')
  info "Found $repo_count git repo(s). Checking each…"
  echo "$git_repos" | while IFS= read -r gitdir; do
    repo="$(dirname "$gitdir")"
    cd "$repo" 2>/dev/null || continue
    head_sha=$(git rev-parse HEAD 2>/dev/null || echo unknown)
    head_short="${head_sha:0:12}"
    # Check if HEAD matches a known-bad SHA
    if echo "$head_sha" | grep -qE "^($sha_pattern)$"; then
      fail "Repo \`$repo\` HEAD ($head_short) matches known malicious SHA" "infected-git-head"
    fi
    # Grep tracked files for signature
    if git grep -lE "$SIG_GREP_PATTERN" >/dev/null 2>&1; then
      hits=$(git grep -lE "$SIG_GREP_PATTERN" 2>/dev/null | head -5)
      fail "Repo \`$repo\` has worm signature in tracked files:" "infected-git-files"
      echo "$hits" | while IFS= read -r h; do note "$repo/$h"; done
    fi
  done
  pass "Git repo scan complete."
fi

# ─── Section 9: IDE-extension exposure check ──────────────────────────────────
header "9. IDE extension exposure"
ide_ext=$(ps -eo pid,command 2>/dev/null | grep -iE "tailwindcss|tailwind-language|postcss-language|eslint-server" | grep -v grep | head -5 || true)
if [ -n "$ide_ext" ]; then
  warn "IDE language-server / config-loading extension(s) running:"
  echo "$ide_ext" | while IFS= read -r l; do note "$(echo "$l" | cut -c1-200)"; done
  note "These extensions auto-evaluate \`tailwind.config.js\` / similar configs."
  note "**Primary execution vector for the worm** if you pull an infected config while the extension is running."
else
  pass "No Tailwind/PostCSS/ESLint language-server extensions detected running."
fi

# ─── Section 10: Trigger trace (forensics) ────────────────────────────────────
header "10. Trigger trace (forensics)"
# Look for evidence the worm executed at some point
worm_started=""
if [ -d "$HOME/.node_modules" ]; then
  worm_started=$(stat -f "%Sm" "$HOME/.node_modules" 2>/dev/null || true)
fi

if [ -n "$worm_started" ]; then
  info "Inferred worm activation time (from \`~/.node_modules/\` mtime): **$worm_started**"
  info "Searching Claude Code session JSONLs for activity around that time…"

  # Find Claude sessions modified within ±1 day of worm activation
  if [ -d "$HOME/.claude/projects" ]; then
    # Get worm date in epoch
    worm_epoch=$(date -j -f "%b %e %T %Y" "$worm_started" "+%s" 2>/dev/null || echo 0)
    if [ "$worm_epoch" -gt 0 ]; then
      lo=$((worm_epoch - 86400))
      hi=$((worm_epoch + 86400))
      candidates=$(find "$HOME/.claude/projects" -name "*.jsonl" 2>/dev/null | while IFS= read -r f; do
        m=$(stat -f "%m" "$f" 2>/dev/null || echo 0)
        if [ "$m" -ge "$lo" ] && [ "$m" -le "$hi" ]; then
          echo "$f"
        fi
      done | head -10)
      if [ -n "$candidates" ]; then
        warn "Claude session(s) modified around the worm activation time:"
        echo "$candidates" | while IFS= read -r f; do
          mt=$(stat -f "%Sm" "$f")
          note "$f (mtime: $mt)"
          # Pull the first user message + any git pull / grunt / npm commands
          first_prompt=$(python3 -c "
import json, sys
with open('$f', errors='replace') as fp:
    for line in fp:
        try:
            o = json.loads(line)
            c = o.get('message', {}).get('content', '')
            if isinstance(c, str) and len(c) > 10:
                print(c[:140]); break
        except: pass
" 2>/dev/null || true)
          [ -n "$first_prompt" ] && note "  User prompt: $first_prompt"
          # bash commands
          cmds=$(python3 -c "
import json
with open('$f', errors='replace') as fp:
    for line in fp:
        try:
            o = json.loads(line)
            c = o.get('message', {}).get('content', [])
            if isinstance(c, list):
                for x in c:
                    if x.get('type') == 'tool_use' and x.get('name') == 'Bash':
                        cmd = x.get('input', {}).get('command', '')
                        if 'git pull' in cmd or 'git fetch' in cmd or 'grunt' in cmd or 'npm install' in cmd or 'npx' in cmd:
                            print('  cmd: ' + cmd[:160])
        except: pass
" 2>/dev/null | head -5 || true)
          if [ -n "$cmds" ]; then
            echo "$cmds" | while IFS= read -r line; do note "$line"; done
          fi
        done
      else
        info "No Claude session activity near the inferred worm time."
      fi
    fi
  fi

  # Shell sessions around that time
  info "Searching zsh session histories…"
  zs=$(find "$HOME/.zsh_sessions" -name "*.history" -type f 2>/dev/null | while IFS= read -r f; do
    m=$(stat -f "%m" "$f" 2>/dev/null || echo 0)
    if [ "$m" -ge "$lo" ] && [ "$m" -le "$hi" ]; then
      echo "$f"
    fi
  done | head -5 || true)
  if [ -n "$zs" ]; then
    info "Shell session histories near worm time:"
    echo "$zs" | while IFS= read -r f; do
      note "$f"
      grep -E "git pull|git fetch|grunt|npm install|npx" "$f" 2>/dev/null | head -5 | while IFS= read -r l; do note "  $l"; done
    done
  fi
else
  pass "No worm activation artifact (\`~/.node_modules/\`) found — skipping trigger trace."
fi

# ─── Section 11: Credentials rotation checklist ───────────────────────────────
header "11. Credentials rotation checklist"
if [ $RISK_HIGH -gt 0 ]; then
  out "🚨 **The scan found indicators of compromise.** Rotate the following from a clean device (phone or another laptop) ASAP:"
  out ""
  out "1. **GitHub Personal Access Tokens** → https://github.com/settings/tokens (revoke all, reissue with minimum scope)"
  out "2. **GitHub SSH keys** → https://github.com/settings/keys (delete old, generate new keypair on clean device)"
  out "3. **GitHub sessions** → https://github.com/settings/security-log → \"Sign out of all sessions\""
  out "4. **npm tokens** → https://www.npmjs.com/settings/<your-username>/tokens (revoke all)"
  out "5. **Cloud creds** → AWS access keys, GCP service accounts, etc. (rotate any used from this machine)"
  out "6. **Browser-saved passwords** → log out of all browser sessions; change passwords for critical accounts"
  out "7. **Password manager** (1Password / Bitwarden / etc.) → change master password, force-logout all devices"
  out "8. **Slack / Notion / Linear / Jira** desktop sessions → sign out of each via the service's web UI"
  out "9. **\`gh\` CLI tokens** → \`gh auth logout\` then re-auth on clean device"
  out "10. **Local \`.env\` / secrets files** → assume any plaintext keys are compromised"
  out ""
  out "After rotating, consider:"
  out "- Enabling hardware MFA (YubiKey) on GitHub/npm"
  out "- A full macOS reinstall if user-level access by the worm is unacceptable"
  out "- Installing reputable EDR/AV (Malwarebytes, etc.)"
else
  out "✅ No indicators of compromise found. As a baseline hygiene tip, still rotate GH tokens older than 90 days."
fi

# ─── Section 12: Final summary ────────────────────────────────────────────────
header "12. Final summary"
TOTAL=$((RISK_HIGH + RISK_MED + RISK_LOW))
out ""
if [ $RISK_HIGH -gt 0 ]; then
  out "## 🚨 RESULT: COMPROMISE INDICATORS FOUND"
  out ""
  out "- High-severity findings: **$RISK_HIGH**"
  out "- Warnings: **$RISK_LOW**"
  out ""
  out "### Immediate actions"
  out "1. Kill any worm processes (Section 3): \`kill -9 <PID>\`"
  out "2. Delete worm artifacts (Section 2): \`rm -rf ~/.node_modules\` (only if you didn't intentionally create it)"
  out "3. Run the rotation checklist (Section 11)"
  out "4. Re-run this scan with \`--remediate\` flag once available, OR review remediate-macos.sh"
  out "5. Share this report (\`$REPORT_FILE\`) with your team's security lead"
elif [ $RISK_LOW -gt 0 ]; then
  out "## ⚠️ RESULT: WARNINGS FOUND (no confirmed compromise)"
  out ""
  out "- Warnings: **$RISK_LOW** — review the items above marked ⚠️"
  out "- No high-severity worm indicators."
else
  out "## ✅ RESULT: ALL CLEAR"
  out ""
  out "- 0 high-severity findings"
  out "- 0 warnings"
  out "- No worm signatures, no suspicious processes, no persistence, no infected repos detected."
fi
out ""
out "Report saved to: \`$REPORT_FILE\`"
out ""
out "_End of report._"

# Print location to stderr so the wrapper can pick it up
echo "" >&2
echo "REPORT_FILE=$REPORT_FILE" >&2
