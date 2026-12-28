#Requires -Version 5.1
<#
.SYNOPSIS
    Nightpulse Labs - AD & Mail DNS QuickCheck CLI (Free MIT Teaser v1.0.0).
.DESCRIPTION
    100% Read-Only quick security check (10 core checks) for local Active Directory
    and optional public mail DNS records (SPF / DMARC). Zero telemetry, zero external dependencies.
    For the full 60-check suite (AD + Entra ID + Exchange Online + Hybrid, Desktop GUI,
    Auto-PDF, NIS2/CH-DSG/ISO 27001 compliance & custom logo branding):
    https://nightpulselabs.com/tools/ad-entra-identity-health-check.html
.EXAMPLE
    .\Get-AdQuickCheck.ps1
.EXAMPLE
    .\Get-AdQuickCheck.ps1 -MailDomain contoso.com -Json
#>

[CmdletBinding()]
param(
    [string]$MailDomain = '',
    [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$results = [System.Collections.Generic.List[object]]::new()

function Add-CheckResult {
    param([string]$Id, [string]$Name, [string]$Status, [string]$Detail)
    $results.Add([PSCustomObject]@{ Id = $Id; Check = $Name; Status = $Status; Detail = $Detail })
}

# --- Active Directory Checks (1..8) ---
$adReady = $false
if (Get-Module -ListAvailable -Name ActiveDirectory) {
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
        $domain = Get-ADDomain -ErrorAction Stop
        $adReady = $true
    }
    catch { }
}

if (-not $adReady) {
    Add-CheckResult 'AD-00' 'Active Directory Connection' 'SKIP' 'RSAT ActiveDirectory module not installed or host not domain-joined.'
}
else {
    $users = @(Get-ADUser -Filter * -Properties PasswordLastSet, PasswordNeverExpires, PasswordNotRequired, DoesNotRequirePreAuth, ServicePrincipalName, LastLogonDate, AdminCount -ErrorAction SilentlyContinue)

    # 1. KRBTGT age
    try {
        $krbtgt = Get-ADUser -Identity 'krbtgt' -Properties PasswordLastSet -ErrorAction Stop
        $days = if ($krbtgt.PasswordLastSet) { [int]((Get-Date) - $krbtgt.PasswordLastSet).TotalDays } else { 9999 }
        $st = if ($days -gt 365) { 'FAIL' } elseif ($days -gt 180) { 'WARN' } else { 'PASS' }
        Add-CheckResult 'AD-01' 'KRBTGT Password Age' $st "$days days old (recommended <= 180d)"
    } catch { Add-CheckResult 'AD-01' 'KRBTGT Password Age' 'SKIP' $_.Exception.Message }

    # 2. Kerberoasting SPNs
    $spns = @($users | Where-Object { $_.Enabled -and $_.SamAccountName -ne 'krbtgt' -and @($_.ServicePrincipalName).Count -gt 0 })
    Add-CheckResult 'AD-02' 'Kerberoasting User SPNs' $(if ($spns.Count -ge 3) { 'FAIL' } elseif ($spns.Count -gt 0) { 'WARN' } else { 'PASS' }) "$($spns.Count) enabled user(s) with SPN"

    # 3. AS-REP Roasting
    $asrep = @($users | Where-Object { $_.Enabled -and $_.DoesNotRequirePreAuth -eq $true })
    Add-CheckResult 'AD-03' 'AS-REP Roasting (No Pre-Auth)' $(if ($asrep.Count -gt 0) { 'FAIL' } else { 'PASS' }) "$($asrep.Count) account(s)"

    # 4. Tier-0 Admins via language-independent Well-Known SIDs
    $domSid = $domain.DomainSID.Value
    $tier0 = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($rid in @('512', '518', '519')) {
        try {
            $g = Get-ADGroup -Identity "$domSid-$rid" -ErrorAction Stop
            @(Get-ADGroupMember -Identity $g -Recursive -ErrorAction Stop | Where-Object { $_.objectClass -eq 'user' }) | ForEach-Object { [void]$tier0.Add($_.SamAccountName) }
        } catch { }
    }
    Add-CheckResult 'AD-05' 'Tier-0 Admin Group Size' $(if ($tier0.Count -gt 10) { 'FAIL' } elseif ($tier0.Count -gt 5) { 'WARN' } else { 'PASS' }) "$($tier0.Count) unique member(s) (recommended <= 5)"

    # 5. Privileged PasswordNeverExpires
    $pne = @($users | Where-Object { $_.Enabled -and ($_.AdminCount -eq 1 -or $tier0.Contains($_.SamAccountName)) -and $_.PasswordNeverExpires -eq $true })
    Add-CheckResult 'AD-06' 'Admins with PasswordNeverExpires' $(if ($pne.Count -gt 0) { 'FAIL' } else { 'PASS' }) "$($pne.Count) account(s)"

    # 6. PasswordNotRequired
    $pnr = @($users | Where-Object { $_.Enabled -and $_.PasswordNotRequired -eq $true })
    Add-CheckResult 'AD-10' 'Accounts with PasswordNotRequired' $(if ($pnr.Count -gt 0) { 'FAIL' } else { 'PASS' }) "$($pnr.Count) account(s)"

    # 7. Default Password Policy
    try {
        $pol = Get-ADDefaultDomainPasswordPolicy -ErrorAction Stop
        $st = if ($pol.MinPasswordLength -lt 8 -or -not $pol.ComplexityEnabled) { 'FAIL' } elseif ($pol.MinPasswordLength -lt 12) { 'WARN' } else { 'PASS' }
        Add-CheckResult 'AD-11' 'Default Password Policy' $st "MinLen=$($pol.MinPasswordLength), Complexity=$($pol.ComplexityEnabled), Lockout=$($pol.LockoutThreshold)"
    } catch { Add-CheckResult 'AD-11' 'Default Password Policy' 'SKIP' $_.Exception.Message }

    # 8. AD Recycle Bin
    try {
        $rb = Get-ADOptionalFeature -Filter 'Name -like "Recycle Bin Feature"' -ErrorAction Stop
        $en = ($null -ne $rb -and @($rb.EnabledScopes).Count -gt 0)
        Add-CheckResult 'AD-12' 'AD Recycle Bin' $(if ($en) { 'PASS' } else { 'WARN' }) "Enabled=$en"
    } catch { Add-CheckResult 'AD-12' 'AD Recycle Bin' 'SKIP' $_.Exception.Message }
}

# --- Optional Mail DNS Checks (9..10) ---
if (-not [string]::IsNullOrWhiteSpace($MailDomain)) {
    try {
        $spf = @(Resolve-DnsName -Name $MailDomain -Type TXT -ErrorAction Stop | Where-Object { $_.Type -eq 'TXT' } | ForEach-Object { ($_.Strings -join '') } | Where-Object { $_ -match '^v=spf1\b' })
        $st  = if ($spf.Count -eq 1 -and $spf[0] -match '(-all|~all)\s*$') { 'PASS' } else { 'FAIL' }
        Add-CheckResult 'EX-01' "SPF Record ($MailDomain)" $st $(if ($spf.Count -gt 0) { $spf[0] } else { 'Missing SPF record' })
    } catch { Add-CheckResult 'EX-01' "SPF Record ($MailDomain)" 'FAIL' 'No TXT record found' }

    try {
        $dm = @(Resolve-DnsName -Name "_dmarc.$MailDomain" -Type TXT -ErrorAction Stop | Where-Object { $_.Type -eq 'TXT' } | ForEach-Object { ($_.Strings -join '') } | Where-Object { $_ -match '^v=DMARC1\b' })
        $st = if ($dm.Count -eq 0) { 'FAIL' } elseif ($dm[0] -match 'p=none\b') { 'WARN' } else { 'PASS' }
        Add-CheckResult 'EX-03' "DMARC Record ($MailDomain)" $st $(if ($dm.Count -gt 0) { $dm[0] } else { 'Missing _dmarc record' })
    } catch { Add-CheckResult 'EX-03' "DMARC Record ($MailDomain)" 'FAIL' 'Missing _dmarc record' }
}

if ($Json) {
    $results | ConvertTo-Json -Depth 4
    return
}

Write-Host ''
Write-Host '=== Nightpulse Labs - AD & Mail DNS QuickCheck CLI (Free MIT v1.0.0) ===' -ForegroundColor Cyan
$results | Format-Table -AutoSize
Write-Host 'Want all 60 Read-Only checks (AD + Entra ID + Exchange Online + Hybrid),' -ForegroundColor DarkCyan
Write-Host 'Native Windows Desktop GUI, Interactive HTML + Auto-PDF & NIS2/CH-DSG/ISO 27001 mapping?' -ForegroundColor DarkCyan
Write-Host '-> https://nightpulselabs.com/tools/ad-entra-identity-health-check.html' -ForegroundColor Cyan
Write-Host ''
