<#
.SYNOPSIS
    VerifyStack DevSecOps Security & Supply-Chain Scanner (W08).

.DESCRIPTION
    Runs dependency vulnerability audits (`cargo audit`, `npm audit` in `frontend/`),
    scans tracked repository files for leaked secret patterns (`AKIA`, `BEGIN PRIVATE KEY`,
    `vs_ci_`, `vs_run_` outside tests/docs, hardcoded passwords), verifies absence of
    `unsafe` Rust code, validates GitHub Actions SHA pinning, and prints a structured summary.
#>
[CmdletBinding()]
param(
    [switch]$SkipCargoAudit,
    [switch]$SkipNpmAudit,
    [string]$RepoRoot = ""
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    $RepoRoot = Split-Path -Parent $PSScriptRoot
}
$RepoRoot = (Resolve-Path $RepoRoot).Path

$results = New-Object System.Collections.Generic.List[PSCustomObject]
$script:TotalFailures = 0

function Add-CheckResult {
    param(
        [string]$Check,
        [ValidateSet("PASS", "WARN", "FAIL", "SKIP")]
        [string]$Status,
        [int]$Findings,
        [string]$Details
    )
    if ($Status -eq "FAIL") {
        $script:TotalFailures++
    }
    $results.Add([PSCustomObject]@{
        Check    = $Check
        Status   = $Status
        Findings = $Findings
        Details  = $Details
    })
}

Push-Location $RepoRoot
try {
    Write-Host "=== VerifyStack Security Scan ===" -ForegroundColor Cyan
    Write-Host "Repository: $RepoRoot"
    Write-Host "Timestamp : $(Get-Date -Format 'yyyy-MM-ddTHH:mm:ssK')"
    Write-Host ""

    # -------------------------------------------------------------------------
    # 1. cargo audit
    # -------------------------------------------------------------------------
    if ($SkipCargoAudit) {
        Add-CheckResult -Check "cargo-audit" -Status "SKIP" -Findings 0 -Details "Skipped via -SkipCargoAudit"
    }
    else {
        $cargoAuditCmd = Get-Command cargo-audit -ErrorAction SilentlyContinue
        if (-not $cargoAuditCmd) {
            Add-CheckResult -Check "cargo-audit" -Status "WARN" -Findings 0 -Details "cargo-audit binary not installed locally"
        }
        else {
            Write-Host "[1/5] Running cargo audit..."
            $prevErrPref = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            $auditOut = & cargo audit 2>&1
            $auditExit = $LASTEXITCODE
            $ErrorActionPreference = $prevErrPref

            if ($auditExit -eq 0) {
                Add-CheckResult -Check "cargo-audit" -Status "PASS" -Findings 0 -Details "0 known Cargo advisories"
            }
            else {
                $vulnLine = ($auditOut | Select-String -Pattern "error:|vulnerabilit|warning:" | Select-Object -First 3) -join " | "
                if ([string]::IsNullOrWhiteSpace($vulnLine)) {
                    $vulnLine = ($auditOut | Select-Object -Last 3) -join " | "
                }
                Add-CheckResult -Check "cargo-audit" -Status "FAIL" -Findings 1 -Details "Exit $auditExit`: $vulnLine"
            }
        }
    }

    # -------------------------------------------------------------------------
    # 2. npm audit (frontend/)
    # -------------------------------------------------------------------------
    if ($SkipNpmAudit) {
        Add-CheckResult -Check "npm-audit" -Status "SKIP" -Findings 0 -Details "Skipped via -SkipNpmAudit"
    }
    else {
        $frontendDir = Join-Path $RepoRoot "frontend"
        $npmCmd = Get-Command npm -ErrorAction SilentlyContinue
        if (-not (Test-Path (Join-Path $frontendDir "package-lock.json"))) {
            Add-CheckResult -Check "npm-audit" -Status "FAIL" -Findings 1 -Details "frontend/package-lock.json missing"
        }
        elseif (-not $npmCmd) {
            Add-CheckResult -Check "npm-audit" -Status "WARN" -Findings 0 -Details "npm CLI not installed locally"
        }
        else {
            Write-Host "[2/5] Running npm audit --audit-level=high in frontend/..."
            Push-Location $frontendDir
            try {
                $prevErrPref = $ErrorActionPreference
                $ErrorActionPreference = "Continue"
                $npmOut = & npm audit --audit-level=high 2>&1
                $npmExit = $LASTEXITCODE
                $ErrorActionPreference = $prevErrPref
            }
            finally {
                Pop-Location
            }

            if ($npmExit -eq 0) {
                $summaryLine = ($npmOut | Select-String -Pattern "found \d+ vulnerabilit" | Select-Object -Last 1)
                $detail = if ($summaryLine) { $summaryLine.ToString().Trim() } else { "0 high/critical npm vulnerabilities" }
                Add-CheckResult -Check "npm-audit" -Status "PASS" -Findings 0 -Details $detail
            }
            else {
                $errSnippet = ($npmOut | Select-Object -Last 4) -join " | "
                Add-CheckResult -Check "npm-audit" -Status "FAIL" -Findings 1 -Details "Exit $npmExit`: $errSnippet"
            }
        }
    }

    # -------------------------------------------------------------------------
    # 3. Tracked repository secret-pattern scan
    # -------------------------------------------------------------------------
    Write-Host "[3/5] Scanning tracked repository files for secret patterns..."
    $trackedFiles = & git ls-files
    $binaryExtPattern = '\.(png|jpe?g|gif|webp|ico|woff2?|ttf|eot|pdf|zip|gz|tar|exe|dll|so|dylib|crt|pem)$'

    $akiaFindings = New-Object System.Collections.Generic.List[string]
    $privKeyFindings = New-Object System.Collections.Generic.List[string]
    $tokenFindings = New-Object System.Collections.Generic.List[string]
    $passwordFindings = New-Object System.Collections.Generic.List[string]

    foreach ($relPath in $trackedFiles) {
        if ($relPath -match $binaryExtPattern) { continue }
        if ($relPath -eq "scripts/security-scan.ps1") { continue }

        $fullPath = Join-Path $RepoRoot $relPath
        if (-not (Test-Path $fullPath -PathType Leaf)) { continue }

        $lines = Get-Content -Path $fullPath -ErrorAction SilentlyContinue
        if ($null -eq $lines) { continue }

        $isDocOrTest = ($relPath -match '^(docs/|tests/|.*/tests/|SECURITY\.md$|CONTRIBUTING\.md$|\.coderabbit\.yaml$|scripts/)')
        $isAllowedEnvOrLock = ($relPath -match '(^|/)\.env\.example$|Cargo\.lock$|package-lock\.json$')
        $isSqlMigration = ($relPath -match '^database/migrations/.*\.sql$')

        for ($i = 0; $i -lt $lines.Count; $i++) {
            $lineNum = $i + 1
            $line = $lines[$i]

            # (a) AWS Access Key IDs (AKIA + 16 base32/alnum chars, or bare AKIA outside SQL constraints/docs)
            if ($line -match '\bAKIA[0-9A-Z]{16}\b') {
                $akiaFindings.Add("${relPath}:${lineNum}")
            }
            elseif (($line -match '\bAKIA\b') -and (-not $isDocOrTest) -and (-not $isSqlMigration)) {
                $akiaFindings.Add("${relPath}:${lineNum} (bare AKIA)")
            }

            # (b) Private key headers
            if ($line -match '-----BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY-----') {
                $privKeyFindings.Add("${relPath}:${lineNum}")
            }

            # (c) vs_ci_ / vs_run_ tokens outside tests/docs/migrations/prefix definitions
            if (-not $isDocOrTest -and -not $isSqlMigration) {
                $isPrefixConstOrGuard = (
                    $line -match 'CI_TOKEN_PREFIX|RUNNER_TOKEN_PREFIX|lower\.contains\("vs_(ci|run)_"\)|^\s*///|^\s*//' -or
                    $relPath -eq "apps/api/README.md"
                )
                if (-not $isPrefixConstOrGuard -and $line -match 'vs_(ci|run)_[A-Za-z0-9_-]*\.[A-Za-z0-9._-]+') {
                    $tokenFindings.Add("${relPath}:${lineNum}")
                }
                elseif (-not $isPrefixConstOrGuard -and $line -match '\bvs_(ci|run)_[A-Za-z0-9_-]{6,}') {
                    $tokenFindings.Add("${relPath}:${lineNum}")
                }
            }

            # (d) Hardcoded password / secret / api_key literals in source/config
            if (-not $isDocOrTest -and -not $isAllowedEnvOrLock -and ($relPath -notmatch '\.md$')) {
                if ($line -match '(?i)\b(password|passwd|client_secret|api_secret|signing_key)\b\s*[:=]\s*["'']([^"''\s]{8,})["'']') {
                    $val = $Matches[2]
                    $isPlaceholder = ($val -match '(?i)^(CHANGE_ME|placeholder|synthetic-local-|dummy|example|test|<|\$\{|\{\{)')
                    if (-not $isPlaceholder -and ($line -notmatch '^\s*(#|//|///)')) {
                        $passwordFindings.Add("${relPath}:${lineNum}")
                    }
                }
            }
        }
    }

    if ($akiaFindings.Count -eq 0) {
        Add-CheckResult -Check "secret-akia" -Status "PASS" -Findings 0 -Details "No AWS AKIA access keys in tracked files"
    }
    else {
        Add-CheckResult -Check "secret-akia" -Status "FAIL" -Findings $akiaFindings.Count -Details ($akiaFindings -join ", ")
    }

    if ($privKeyFindings.Count -eq 0) {
        Add-CheckResult -Check "secret-private-key" -Status "PASS" -Findings 0 -Details "No PEM private key headers in tracked files"
    }
    else {
        Add-CheckResult -Check "secret-private-key" -Status "FAIL" -Findings $privKeyFindings.Count -Details ($privKeyFindings -join ", ")
    }

    if ($tokenFindings.Count -eq 0) {
        Add-CheckResult -Check "secret-vs-tokens" -Status "PASS" -Findings 0 -Details "No vs_ci_/vs_run_ credentials outside tests/docs"
    }
    else {
        Add-CheckResult -Check "secret-vs-tokens" -Status "FAIL" -Findings $tokenFindings.Count -Details ($tokenFindings -join ", ")
    }

    if ($passwordFindings.Count -eq 0) {
        Add-CheckResult -Check "secret-hardcoded-pw" -Status "PASS" -Findings 0 -Details "No hardcoded password/secret literals in source/config"
    }
    else {
        Add-CheckResult -Check "secret-hardcoded-pw" -Status "FAIL" -Findings $passwordFindings.Count -Details ($passwordFindings -join ", ")
    }

    # -------------------------------------------------------------------------
    # 4. Rust unsafe code check
    # -------------------------------------------------------------------------
    Write-Host "[4/5] Checking Rust source for unsafe code & workspace lint..."
    $unsafeFindings = New-Object System.Collections.Generic.List[string]
    $cargoToml = Get-Content -Path (Join-Path $RepoRoot "Cargo.toml") -Raw
    $hasForbid = ($cargoToml -match 'unsafe_code\s*=\s*"forbid"')

    foreach ($relPath in ($trackedFiles | Where-Object { $_ -match '\.rs$' })) {
        $fullPath = Join-Path $RepoRoot $relPath
        if (-not (Test-Path $fullPath -PathType Leaf)) { continue }
        $lines = Get-Content -Path $fullPath -ErrorAction SilentlyContinue
        if ($null -eq $lines) { continue }

        for ($i = 0; $i -lt $lines.Count; $i++) {
            $lineNum = $i + 1
            $codeOnly = ($lines[$i] -replace '//.*$', '')
            # Remove double-quoted string literals so error messages mentioning "unsafe" do not trigger
            $codeOnly = ($codeOnly -replace '"([^"\\]|\\.)*"', '""')
            if ($codeOnly -match '\bunsafe\s*(\{|fn\b|impl\b|trait\b|extern\b|mod\b)') {
                $unsafeFindings.Add("${relPath}:${lineNum}")
            }
        }
    }

    if ($hasForbid -and $unsafeFindings.Count -eq 0) {
        Add-CheckResult -Check "rust-unsafe-forbid" -Status "PASS" -Findings 0 -Details "workspace unsafe_code=forbid active; 0 unsafe blocks"
    }
    else {
        $msg = if (-not $hasForbid) { "Missing unsafe_code=forbid in Cargo.toml" } else { $unsafeFindings -join ", " }
        Add-CheckResult -Check "rust-unsafe-forbid" -Status "FAIL" -Findings ([Math]::Max(1, $unsafeFindings.Count)) -Details $msg
    }

    # -------------------------------------------------------------------------
    # 5. GitHub Actions SHA pinning check
    # -------------------------------------------------------------------------
    Write-Host "[5/5] Verifying GitHub Actions SHA pinning..."
    $unpinned = New-Object System.Collections.Generic.List[string]
    $wfDir = Join-Path $RepoRoot ".github/workflows"
    if (Test-Path $wfDir) {
        $wfFiles = Get-ChildItem -Path $wfDir -Filter "*.yml"
        foreach ($wf in $wfFiles) {
            $lines = Get-Content -Path $wf.FullName
            for ($i = 0; $i -lt $lines.Count; $i++) {
                if ($lines[$i] -match '^\s*-?\s*uses:\s*([^\s#]+)') {
                    $ref = $Matches[1]
                    if ($ref.StartsWith('./')) { continue }
                    if ($ref -notmatch '^[^/]+/[^@]+@[0-9a-f]{40}$') {
                        $unpinned.Add("$($wf.Name):$($i + 1) ($ref)")
                    }
                }
            }
        }
    }

    if ($unpinned.Count -eq 0) {
        Add-CheckResult -Check "gha-sha-pinning" -Status "PASS" -Findings 0 -Details "All third-party workflow actions pinned to 40-char SHA"
    }
    else {
        Add-CheckResult -Check "gha-sha-pinning" -Status "FAIL" -Findings $unpinned.Count -Details ($unpinned -join ", ")
    }

    # -------------------------------------------------------------------------
    # Structured Summary Output
    # -------------------------------------------------------------------------
    Write-Host ""
    Write-Host "=== Security Scan Summary ===" -ForegroundColor Cyan
    $results | Format-Table -AutoSize -Wrap

    if ($script:TotalFailures -gt 0) {
        Write-Host "RESULT: FAILED ($script:TotalFailures failing check(s))" -ForegroundColor Red
        exit 1
    }
    else {
        Write-Host "RESULT: PASSED (0 security gate failures)" -ForegroundColor Green
        exit 0
    }
}
finally {
    Pop-Location
}
