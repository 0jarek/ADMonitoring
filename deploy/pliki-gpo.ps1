<# Serwery plików, krok 1: GPO z audytem plików. Uruchom raz na kontrolerze domeny jako administrator domeny.
   -Ou: jednostka z serwerami plików (nie z kontrolerami). Włącza audyt „File System”, „Handle Manipulation”, „File Share” i „Audit Policy Change” oraz powiększa dziennik Security.
   Sam audyt niczego jeszcze nie zapisuje: które foldery obejmie, ustala pliki-sacl.ps1. Na serwerach plików nic nie instalujemy. #>
param([Parameter(Mandatory)][string]$Ou, [string]$Name = 'ADMonitoring - audyt plikow', [int]$LogMB = 1024)
$ErrorActionPreference = 'Stop'
Import-Module GroupPolicy, ActiveDirectory
try {
    $d = Get-ADDomain; $dc = [Net.Dns]::GetHostEntry('').HostName; Get-ADOrganizationalUnit $Ou -Server $dc | Out-Null
    $g = Get-GPO -Name $Name -Server $dc -ErrorAction SilentlyContinue; if (-not $g) { $g = New-GPO -Name $Name -Server $dc -Comment 'ADMonitoring: audyt plików' }
    if (-not ((Get-GPInheritance -Target $Ou -Server $dc).GpoLinks | Where-Object GpoId -eq $g.Id)) { New-GPLink -Guid $g.Id -Target $Ou -Server $dc | Out-Null }
    Set-GPRegistryValue -Guid $g.Id -Server $dc -Key 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' -ValueName SCENoApplyLegacyAuditPolicy -Type DWord -Value 1 | Out-Null
    Set-GPRegistryValue -Guid $g.Id -Server $dc -Key 'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security' -ValueName MaxSize -Type DWord -Value ($LogMB * 1024) | Out-Null
    $sub = @(@('File System', '0cce921d', 3), @('Handle Manipulation', '0cce9223', 3), @('File Share', '0cce9224', 1), @('Audit Policy Change', '0cce922f', 3))
    $t = @{ 1 = 'Success'; 3 = 'Success and Failure' }
    $csv = @('Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value') + ($sub | ForEach-Object { ",System,Audit $($_[0]),{$($_[1])-69ae-11d9-bed3-505054503030},$($t[$_[2]]),,$($_[2])" })
    $enc = New-Object Text.UTF8Encoding $false; $pol = "\\$dc\SYSVOL\$($d.DNSRoot)\Policies\{$($g.Id)}"; $dir = "$pol\Machine\Microsoft\Windows NT\Audit"
    New-Item $dir -ItemType Directory -Force | Out-Null; [IO.File]::WriteAllText("$dir\audit.csv", (($csv -join "`r`n") + "`r`n"), $enc)
    # rozszerzenie „Audit Policy” i nowy numer wersji w AD oraz w gpt.ini, inaczej serwery nie przeczytają zmiany
    $p = "CN={$($g.Id)},CN=Policies,CN=System,$($d.DistinguishedName)"; $o = Get-ADObject $p -Properties gPCMachineExtensionNames, versionNumber -Server $dc
    $ext = @([regex]::Matches([string]$o.gPCMachineExtensionNames, '\[[^\]]+\]') | ForEach-Object { $_.Value.ToUpper() }) + '[{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]' | Sort-Object -Unique
    $v = [int]$o.versionNumber + 1; Set-ADObject $p -Replace @{ gPCMachineExtensionNames = ($ext -join ''); versionNumber = $v } -Server $dc
    [IO.File]::WriteAllText("$pol\gpt.ini", "[General]`r`nVersion=$v`r`n", $enc)
    "GPO '$Name' podlinkowane do $Ou. Na serwerach plików zadziała po gpupdate."
    exit 0
} catch { "BŁĄD: $_ (linia $($_.InvocationInfo.ScriptLineNumber))"; exit 1 }
