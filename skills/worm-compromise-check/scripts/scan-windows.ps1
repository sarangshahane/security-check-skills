# worm-compromise-check / scan-windows.ps1
# Read-only forensic scan for Shai-Hulud-style npm/JS supply-chain worm compromise.
# Outputs a Markdown report saved to %USERPROFILE%\worm-check-report-<ts>.md.

[CmdletBinding()]
param(
    [int]$Days = 30
)

$ErrorActionPreference = 'Continue'
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$SigFile = Join-Path $ScriptDir 'signatures.txt'
$ShaFile = Join-Path $ScriptDir 'known-shas.txt'

$Timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$ReportFile = Join-Path $env:USERPROFILE "worm-check-report-$Timestamp.md"
$Output = New-Object System.Collections.ArrayList

$RiskHigh = 0
$RiskMed = 0
$RiskLow = 0

# Load signatures and known SHAs
$Signatures = Get-Content $SigFile | Where-Object { $_ -and -not $_.StartsWith('#') }
$KnownShas  = Get-Content $ShaFile | Where-Object { $_ -match '^[0-9a-f]{7,40}$' }
$SigPattern = ($Signatures | ForEach-Object { [regex]::Escape($_) }) -join '|'
$ShaPattern = ($KnownShas) -join '|'

# ─── Helpers ──────────────────────────────────────────────────────────────────
function Out-Md([string]$s)   { $null = $Output.Add($s); $s | Out-File -FilePath $ReportFile -Append -Encoding utf8; Write-Host $s }
function Out-Header([string]$s){ Out-Md ""; Out-Md "## $s"; Out-Md "" }
function Out-Pass([string]$s) { Out-Md "- ✅ $s" }
function Out-Warn([string]$s) { Out-Md "- ⚠️ $s"; $script:RiskLow++ }
function Out-Fail([string]$s) { Out-Md "- 🚨 $s"; $script:RiskHigh++ }
function Out-Info([string]$s) { Out-Md "- $s" }
function Out-Note([string]$s) { Out-Md "  > $s" }

# ─── Report header ────────────────────────────────────────────────────────────
"" | Out-File -FilePath $ReportFile -Encoding utf8
Out-Md "# Worm Compromise Check — Report"
Out-Md ""
Out-Md "_Generated $(Get-Date -Format 'u'). Read-only scan. No machine identity recorded._"
Out-Md ""

# ─── Section 1: IOC signature scan ────────────────────────────────────────────
Out-Header "1. IOC signature scan in dev directories"
$DevDirs = @(
    "$env:USERPROFILE\source",
    "$env:USERPROFILE\Projects",
    "$env:USERPROFILE\Code",
    "$env:USERPROFILE\Documents\GitHub",
    "$env:USERPROFILE\Documents",
    "$env:USERPROFILE\Desktop"
) | Where-Object { Test-Path $_ }

if ($DevDirs.Count -eq 0) {
    Out-Warn "No standard dev directories detected"
} else {
    $hits = @()
    foreach ($d in $DevDirs) {
        Out-Md "Scanning: ``$d``"
        try {
            $h = Get-ChildItem -Path $d -Recurse -File -Include *.js,*.json,*.ts,*.cjs,*.mjs,*.bat,.gitignore -ErrorAction SilentlyContinue |
                 Where-Object { $_.Length -lt 5MB } |
                 Select-String -Pattern $SigPattern -List -ErrorAction SilentlyContinue |
                 Select-Object -ExpandProperty Path -First 50
            if ($h) {
                $hits += $h
                foreach ($f in $h) { Out-Fail "Signature match: ``$f``" }
            }
        } catch { }
    }
    if ($hits.Count -eq 0) { Out-Pass "No worm signature found in any dev directory." }
}

# ─── Section 2: Worm runtime artifact check ───────────────────────────────────
Out-Header "2. Worm runtime artifact check"
$NodeModRoot = Join-Path $env:USERPROFILE ".node_modules"
if (Test-Path $NodeModRoot) {
    Out-Fail "``$NodeModRoot`` exists (unusual location — worm runtime cache)"
    $pkg = Join-Path $NodeModRoot "package.json"
    if (Test-Path $pkg) {
        $deps = Get-Content $pkg -Raw
        if ($deps -match '"axios"' -and $deps -match '"socket\.io-client"') {
            Out-Fail "Contains ``axios`` + ``socket.io-client`` (worm exfil + C2 combo)"
        }
        Out-Note "package.json contents: $($deps -replace "`r?`n",' ')"
    }
    Out-Note "Recommend deletion via the ``--remediate`` flag or ``Remove-Item -Recurse $NodeModRoot``"
} else {
    Out-Pass "``$NodeModRoot`` does not exist."
}

# ─── Section 3: Running process inspection ────────────────────────────────────
Out-Header "3. Running process inspection"
$procs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
         Where-Object { $_.Name -match '^node\.exe' -and $_.CommandLine }
$nodeE = $procs | Where-Object { $_.CommandLine -match ' -e ' }
if ($nodeE) {
    Out-Fail "Found node.exe -e (inline-eval) process(es):"
    $nodeE | Select-Object -First 5 | ForEach-Object {
        Out-Note "PID $($_.ProcessId): $($_.CommandLine.Substring(0,[Math]::Min($_.CommandLine.Length,180)))..."
    }
} else { Out-Pass "No node.exe -e inline-eval processes." }

$sigProc = $procs | Where-Object { $_.CommandLine -match $SigPattern }
if ($sigProc) {
    Out-Fail "Process(es) with worm signature in command line:"
    $sigProc | Select-Object -First 5 | ForEach-Object {
        Out-Note "PID $($_.ProcessId): $($_.CommandLine.Substring(0,[Math]::Min($_.CommandLine.Length,180)))"
    }
} else { Out-Pass "No processes match worm signatures." }

# ─── Section 4: Persistence checks ────────────────────────────────────────────
Out-Header "4. Persistence checks"
# Registry Run keys
$runKeys = @(
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
)
$suspectKeys = @()
foreach ($k in $runKeys) {
    if (Test-Path $k) {
        $vals = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue | Get-Member -MemberType NoteProperty | Where-Object { $_.Name -notmatch '^PS' }
        foreach ($v in $vals) {
            $val = (Get-ItemProperty -Path $k -Name $v.Name).$($v.Name)
            if ($val -match 'node\s+-e|powershell.*-EncodedCommand|atob|invoke-expression|iex\b') {
                $suspectKeys += "$k\$($v.Name) = $val"
            }
        }
    }
}
if ($suspectKeys) {
    Out-Fail "Suspicious Run-key entries:"
    $suspectKeys | ForEach-Object { Out-Note $_ }
} else { Out-Pass "No suspicious Run-key entries." }

# Scheduled tasks
try {
    $tasks = Get-ScheduledTask -ErrorAction SilentlyContinue |
             Where-Object { $_.Actions.Execute -match 'node|powershell|cmd' -and $_.State -ne 'Disabled' }
    $susTasks = $tasks | Where-Object {
        $cmd = ($_.Actions.Arguments + ' ' + $_.Actions.Execute)
        $cmd -match 'node\s+-e|EncodedCommand|atob|invoke-expression|iex\b'
    }
    if ($susTasks) {
        Out-Fail "Suspicious scheduled task(s):"
        $susTasks | ForEach-Object { Out-Note "$($_.TaskName) — $($_.Actions.Execute) $($_.Actions.Arguments)" }
    } else { Out-Pass "No suspicious scheduled tasks." }
} catch {}

# Startup folder
$startup = "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
if (Test-Path $startup) {
    $items = Get-ChildItem $startup -Force
    if ($items.Count -gt 0) {
        Out-Info "Startup folder items: $($items.Count)"
        $items | ForEach-Object { Out-Note $_.Name }
    } else { Out-Pass "Startup folder empty." }
}

# PowerShell profile
if (Test-Path $PROFILE) {
    $prof = Get-Content $PROFILE -Raw
    if ($prof -match 'node\s+-e|invoke-expression|iex\b|atob|FromBase64String') {
        Out-Fail "Suspicious content in PowerShell `$PROFILE` ($PROFILE)"
    } else { Out-Pass "PowerShell `$PROFILE` clean." }
}

# ─── Section 5: SSH integrity ─────────────────────────────────────────────────
Out-Header "5. SSH integrity"
$ssh = Join-Path $env:USERPROFILE ".ssh"
if (Test-Path $ssh) {
    $files = Get-ChildItem $ssh -Force
    Out-Md "``$ssh`` contents:"
    $files | ForEach-Object { Out-Note "$($_.Name) (mtime: $($_.LastWriteTime))" }
    $recent = $files | Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-$Days) }
    if ($recent) {
        Out-Warn "SSH file(s) modified in last $Days days — investigate:"
        $recent | ForEach-Object { Out-Note "$($_.Name): $($_.LastWriteTime)" }
    }
    $ak = Join-Path $ssh "authorized_keys"
    if (Test-Path $ak) {
        $nkeys = (Get-Content $ak | Where-Object { $_ -match '^ssh-' }).Count
        Out-Info "authorized_keys: $nkeys public key(s). Verify each is yours."
    }
} else { Out-Info "No ``~/.ssh/`` directory." }

# ─── Section 6: Network indicators ────────────────────────────────────────────
Out-Header "6. Active outbound connections by node processes"
$nodeConns = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
             Where-Object { $_.RemoteAddress -notmatch '^127\.|^::1$|^::ffff:127\.' } |
             ForEach-Object {
                 $p = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
                 if ($p -and $p.ProcessName -eq 'node') { "$($p.ProcessName) PID $($p.Id) → $($_.RemoteAddress):$($_.RemotePort)" }
             }
if ($nodeConns) {
    Out-Warn "Node process(es) with active outbound connections:"
    $nodeConns | Select-Object -First 10 | ForEach-Object { Out-Note $_ }
} else { Out-Pass "No node processes with active outbound connections." }

# ─── Section 7: Recent file activity ──────────────────────────────────────────
Out-Header "7. Recent file activity (last $Days days)"
try {
    $cutoff = (Get-Date).AddDays(-$Days)
    $recent = Get-ChildItem -Path $env:USERPROFILE -File -Depth 3 -Force -ErrorAction SilentlyContinue |
              Where-Object {
                  $_.LastWriteTime -gt $cutoff -and
                  $_.FullName -notmatch 'AppData\\|\.cache\\|node_modules\\|\.npm\\|\.cursor\\|\.claude\\|Downloads\\|\.git\\'
              } |
              Select-Object -First 30
    if ($recent) {
        Out-Info "Recently modified files in user home (top 30):"
        $recent | ForEach-Object { Out-Note $_.FullName }
    }
} catch { }

if (Test-Path $NodeModRoot) {
    $nmDate = (Get-Item $NodeModRoot).CreationTime
    Out-Fail "``$NodeModRoot`` was created on: $nmDate"
}

# ─── Section 8: Local git repos check ─────────────────────────────────────────
Out-Header "8. Local git repos — SHA & signature check"
$gitRepos = @()
foreach ($d in $DevDirs) {
    try {
        $gitRepos += Get-ChildItem -Path $d -Recurse -Directory -Force -Filter '.git' -Depth 4 -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName
    } catch {}
}
if ($gitRepos.Count -eq 0) {
    Out-Info "No git repos found in standard dev directories."
} else {
    Out-Info "Found $($gitRepos.Count) git repo(s). Checking each…"
    foreach ($g in $gitRepos) {
        $repo = Split-Path $g -Parent
        Push-Location $repo
        try {
            $head = git rev-parse HEAD 2>$null
            if ($head -and ($KnownShas -contains $head)) {
                Out-Fail "Repo ``$repo`` HEAD ($($head.Substring(0,12))) matches known malicious SHA"
            }
            $sigHit = git grep -lE $SigPattern 2>$null
            if ($sigHit) {
                Out-Fail "Repo ``$repo`` has worm signature in tracked files:"
                $sigHit | Select-Object -First 5 | ForEach-Object { Out-Note "$repo\$_" }
            }
        } catch {}
        Pop-Location
    }
    Out-Pass "Git repo scan complete."
}

# ─── Section 9: IDE extension exposure ────────────────────────────────────────
Out-Header "9. IDE extension exposure"
$ext = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
       Where-Object { $_.CommandLine -match 'tailwindcss|tailwind-language|postcss-language|eslint-server' }
if ($ext) {
    Out-Warn "IDE language-server / config-loading extension(s) running:"
    $ext | Select-Object -First 5 | ForEach-Object { Out-Note "PID $($_.ProcessId): $($_.CommandLine.Substring(0,[Math]::Min($_.CommandLine.Length,180)))" }
    Out-Note "These extensions auto-evaluate ``tailwind.config.js`` and similar configs."
    Out-Note "**Primary execution vector** for the worm if you pull an infected config while the extension is running."
} else { Out-Pass "No Tailwind/PostCSS/ESLint language-servers detected." }

# ─── Section 10: Trigger trace ────────────────────────────────────────────────
Out-Header "10. Trigger trace (forensics)"
if (Test-Path $NodeModRoot) {
    $wormTime = (Get-Item $NodeModRoot).CreationTime
    Out-Info "Inferred worm activation time: **$wormTime**"
    $claudeDir = Join-Path $env:USERPROFILE ".claude\projects"
    if (Test-Path $claudeDir) {
        $window = New-TimeSpan -Hours 24
        $candidates = Get-ChildItem -Path $claudeDir -Recurse -Filter "*.jsonl" -ErrorAction SilentlyContinue |
                      Where-Object { ($_.LastWriteTime - $wormTime).Duration() -lt $window } |
                      Select-Object -First 10
        if ($candidates) {
            Out-Warn "Claude session(s) modified near worm activation:"
            foreach ($c in $candidates) {
                Out-Note "$($c.FullName) (mtime: $($c.LastWriteTime))"
                $cmds = Select-String -Path $c.FullName -Pattern '"command":"[^"]*(?:git pull|git fetch|grunt|npm install|npx)[^"]*"' -ErrorAction SilentlyContinue |
                        Select-Object -First 5
                $cmds | ForEach-Object { Out-Note "  cmd: $($_.Matches.Value)" }
            }
        } else {
            Out-Info "No Claude session activity near the inferred worm time."
        }
    }
} else { Out-Pass "No worm activation artifact found — skipping trigger trace." }

# ─── Section 11: Credentials rotation checklist ───────────────────────────────
Out-Header "11. Credentials rotation checklist"
if ($RiskHigh -gt 0) {
    Out-Md "🚨 **Indicators of compromise found.** Rotate the following from a clean device (phone or another laptop) ASAP:"
    Out-Md ""
    Out-Md "1. **GitHub Personal Access Tokens** → https://github.com/settings/tokens (revoke all, reissue with minimum scope)"
    Out-Md "2. **GitHub SSH keys** → https://github.com/settings/keys"
    Out-Md "3. **GitHub sessions** → https://github.com/settings/security-log → ""Sign out of all sessions"""
    Out-Md "4. **npm tokens** → https://www.npmjs.com/settings/<your-username>/tokens"
    Out-Md "5. **Cloud creds** → AWS access keys, GCP service accounts, Azure"
    Out-Md "6. **Browser-saved passwords** → log out everywhere; change critical account passwords"
    Out-Md "7. **Password manager** → change master password, force-logout devices"
    Out-Md "8. **Slack / Notion / Linear / Jira** desktop sessions"
    Out-Md "9. **``gh`` CLI tokens** → ``gh auth logout`` then re-auth on clean device"
    Out-Md "10. **Local ``.env`` / secrets files** → assume compromised"
} else {
    Out-Md "✅ No indicators of compromise found. As baseline hygiene, rotate GH tokens older than 90 days."
}

# ─── Section 12: Final summary ────────────────────────────────────────────────
Out-Header "12. Final summary"
Out-Md ""
if ($RiskHigh -gt 0) {
    Out-Md "## 🚨 RESULT: COMPROMISE INDICATORS FOUND"
    Out-Md ""
    Out-Md "- High-severity findings: **$RiskHigh**"
    Out-Md "- Warnings: **$RiskLow**"
} elseif ($RiskLow -gt 0) {
    Out-Md "## ⚠️ RESULT: WARNINGS FOUND (no confirmed compromise)"
    Out-Md ""
    Out-Md "- Warnings: **$RiskLow**"
} else {
    Out-Md "## ✅ RESULT: ALL CLEAR"
    Out-Md ""
    Out-Md "- 0 high-severity findings"
    Out-Md "- 0 warnings"
}
Out-Md ""
Out-Md "Report saved to: ``$ReportFile``"
Out-Md ""
Write-Host ""
Write-Host "REPORT_FILE=$ReportFile"
