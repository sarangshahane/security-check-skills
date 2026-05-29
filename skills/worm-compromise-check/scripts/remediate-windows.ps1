# worm-compromise-check / remediate-windows.ps1
# Opt-in cleanup script. Prompts for confirmation before each destructive action.
# Run this AFTER reviewing the scan report.

function Confirm-Action([string]$msg) {
    $ans = Read-Host "$msg [y/N]"
    return $ans -match '^[Yy]$'
}

Write-Host "═══════════════════════════════════════════════════════════════"
Write-Host "  worm-compromise-check — remediation"
Write-Host "═══════════════════════════════════════════════════════════════"
Write-Host "This script will prompt you before each destructive action."
Write-Host ""

# 1. Kill worm processes
Write-Host "▶ Hunting for worm processes..."
$sigPattern = "global\['!'\]='9-4659'|global\['_V'\]='A9-4659'|_\`$_1e42|_\`$_ac0e"
$wormProcs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
             Where-Object { $_.Name -eq 'node.exe' -and $_.CommandLine -match $sigPattern }
if ($wormProcs) {
    $wormProcs | ForEach-Object { Write-Host "  Found PID $($_.ProcessId)" }
    if (Confirm-Action "Kill these process(es)?") {
        $wormProcs | ForEach-Object {
            Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
            Write-Host "  killed $($_.ProcessId)"
        }
    }
} else {
    Write-Host "  No worm processes found."
}
Write-Host ""

# 2. Delete worm runtime cache
$nodeModRoot = Join-Path $env:USERPROFILE ".node_modules"
if (Test-Path $nodeModRoot) {
    Write-Host "▶ Found $nodeModRoot (worm runtime cache)"
    Get-ChildItem $nodeModRoot -Force | Format-Table Name, LastWriteTime -AutoSize
    if (Confirm-Action "Delete $nodeModRoot ?") {
        Remove-Item -Path $nodeModRoot -Recurse -Force
        Write-Host "  deleted."
    }
} else {
    Write-Host "  No $nodeModRoot to remove."
}
Write-Host ""

# 3. Print rotation reminder
Write-Host "▶ Reminder — rotate credentials NOW (from a clean device):"
Write-Host "   1. https://github.com/settings/tokens (revoke all)"
Write-Host "   2. https://github.com/settings/keys (delete + regen SSH key)"
Write-Host "   3. https://github.com/settings/security-log (sign out everywhere)"
Write-Host "   4. https://www.npmjs.com/settings/<your-username>/tokens"
Write-Host "   5. AWS, GCP, Slack, Notion, 1Password — see report Section 11"
Write-Host ""
Write-Host "Remediation complete. Re-run scan-windows.ps1 to confirm clean state."
