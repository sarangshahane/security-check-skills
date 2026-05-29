#!/usr/bin/env bash
# worm-compromise-check / remediate-macos.sh
# Opt-in cleanup script. Prompts for confirmation before each destructive action.
# Run this AFTER reviewing the scan report.

set -u
CONFIRM() {
  read -r -p "$1 [y/N] " ans
  [[ "$ans" =~ ^[Yy]$ ]]
}

echo "═══════════════════════════════════════════════════════════════"
echo "  worm-compromise-check — remediation"
echo "═══════════════════════════════════════════════════════════════"
echo "This script will prompt you before each destructive action."
echo ""

# 1. Kill worm processes
echo "▶ Hunting for worm processes..."
worm_pids=$(ps -eo pid,command | grep -E "node -e .*(global\['!'\]='9-4659'|global\['_V'\]='A9-4659'|_\\\$_1e42|_\\\$_ac0e)" | grep -v grep | awk '{print $1}')
if [ -n "$worm_pids" ]; then
  echo "Found PID(s): $worm_pids"
  if CONFIRM "Kill these processes?"; then
    for p in $worm_pids; do kill -9 "$p" && echo "  killed $p"; done
  fi
else
  echo "  No worm processes found."
fi
echo ""

# 2. Delete worm runtime cache
if [ -d "$HOME/.node_modules" ]; then
  echo "▶ Found ~/.node_modules/ (worm runtime cache)"
  ls -la "$HOME/.node_modules"
  if CONFIRM "Delete ~/.node_modules/?"; then
    rm -rf "$HOME/.node_modules"
    echo "  deleted."
  fi
else
  echo "  No ~/.node_modules/ to remove."
fi
echo ""

# 3. Print rotation reminder
echo "▶ Reminder — rotate credentials NOW (from a clean device):"
echo "   1. https://github.com/settings/tokens (revoke all)"
echo "   2. https://github.com/settings/keys (delete + regen SSH key)"
echo "   3. https://github.com/settings/security-log (sign out everywhere)"
echo "   4. https://www.npmjs.com/settings/<your-username>/tokens"
echo "   5. AWS, GCP, Slack, Notion, 1Password — see report Section 11"
echo ""
echo "Remediation complete. Re-run scan-macos.sh to confirm clean state."
