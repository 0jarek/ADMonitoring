<# Treść zasad grupy (GPO) dla ADMonitoring. Uruchom na kontrolerach domeny jako administrator domeny:
     .\gpo-tresc.ps1 -Install      zakłada dziennik ADMonitoring-GPO i zadanie, które działa co 5 minut jako SYSTEM
     .\gpo-tresc.ps1 -Uninstall    usuwa zadanie i skrypt; dziennik zostaje
   Pracuje tylko kontroler z rolą PDC, więc skrypt można założyć na wszystkich: po przeniesieniu roli przejmie to nowy.
   Skrypt tylko czyta SYSVOL i AD, niczego w nich nie zmienia i nie łączy się z siecią. Zapisuje zmienione GPO do dziennika
   ADMonitoring-GPO (event 9101), a dalej zabiera je WEF; dziennik trzeba dopisać do subskrypcji na WEC.
   Hasła z preferencji (cpassword) są wycinane. Z plików bez ustawień (skrypty, instalatory) idzie tylko nazwa, rozmiar i SHA-256. #>
param([switch]$Install, [switch]$Uninstall)
$ErrorActionPreference = 'Stop'
$log = 'ADMonitoring-GPO'; $task = 'ADMonitoring-GPO'; $dir = "$env:ProgramFiles\ADMonitoring"; $me = "$dir\gpo-tresc.ps1"; $stateDir = "$env:ProgramData\ADMonitoring"; $stateFile = "$stateDir\gpo-stan.json"
$maxFile = 1MB; $maxAll = 6MB; $maxHash = 100MB; $maxFiles = 3000; $chunk = 30000

if ($Uninstall) {
    if (Get-ScheduledTask $task -ErrorAction SilentlyContinue) { Unregister-ScheduledTask $task -Confirm:$false }
    Remove-Item $me -Force -ErrorAction SilentlyContinue; 'Usunięto zadanie i skrypt. Dziennik ADMonitoring-GPO został.'; return
}
if ($Install) {
    if ((Get-CimInstance Win32_ComputerSystem).DomainRole -lt 4) { throw 'to nie jest kontroler domeny' }
    New-Item -ItemType Directory -Force $dir, $stateDir | Out-Null
    # stan zmienia tylko SYSTEM i administratorzy: ProgramData domyślnie pozwala zakładać pliki każdemu
    icacls $stateDir /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q | Out-Null
    Copy-Item $PSCommandPath $me -Force; Unblock-File $me
    if (-not [Diagnostics.EventLog]::SourceExists($log)) { New-EventLog -LogName $log -Source $log }
    Limit-EventLog -LogName $log -MaximumSize 64MB -OverflowAction OverwriteAsNeeded
    # zapis tylko SYSTEM i administratorzy; odczyt także NETWORK SERVICE (WEF) i Event Log Readers
    wevtutil sl $log '/ca:O:BAG:SYD:(A;;0x7;;;SY)(A;;0x7;;;BA)(A;;0x1;;;S-1-5-20)(A;;0x1;;;S-1-5-32-573)'; if ($LASTEXITCODE) { throw "wevtutil: kod $LASTEXITCODE" }
    $a = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$me`""
    $t = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5)
    $s = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 1) -StartWhenAvailable
    Register-ScheduledTask $task -Action $a -Trigger $t -Settings $s -Principal (New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -RunLevel Highest) -Description 'ADMonitoring: treść zasad grupy' -Force | Out-Null
    'Gotowe: zadanie ADMonitoring-GPO działa co 5 minut. Dopisz dziennik ADMonitoring-GPO do subskrypcji na WEC.'; return
}

$dom = [DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain()
$fqdn = [Net.Dns]::GetHostEntry('').HostName
if ($dom.PdcRoleOwner.Name -ne $fqdn) { return }
$root = "$((Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters).SysVol)\$($dom.Name)\Policies"
if (-not (Test-Path -LiteralPath $root)) { throw "brak katalogu $root" }
$sha = [Security.Cryptography.SHA256]::Create(); $latin = [Text.Encoding]::GetEncoding(28591)
function Hex([byte[]]$b) { ([BitConverter]::ToString($b) -replace '-').ToLowerInvariant() }
function Get-Files([string]$d) {
    # łącza są pomijane: kto może zapisać w SYSVOL, nie może kazać kontu SYSTEM przeczytać czegoś innego
    foreach ($i in (New-Object IO.DirectoryInfo $d).GetFileSystemInfos()) {
        if ($i.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
        if ($i -is [IO.DirectoryInfo]) { Get-Files $i.FullName } else { $i }
    }
}
$isText = '(?i)(^|\\)(registry\.pol|gpttmpl\.inf|gpt\.ini|(ps)?scripts\.ini|fdeploy1?\.ini|audit\.csv)$|\\preferences\\.+\.xml$'

function Read-Gpo([string]$path) {
    $files = @(); $total = 0
    if ((Test-Path -LiteralPath $path) -and -not ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        foreach ($f in @(Get-Files $path | Sort-Object FullName | Select-Object -First $maxFiles)) {
            $rel = $f.FullName.Substring($path.Length).TrimStart('\'); $x = @{ p = $rel; s = $f.Length }
            if ($f.Length -gt $maxHash) { $x.h = "duży plik, zmieniony $($f.LastWriteTimeUtc.ToString('s'))Z"; $files += $x; continue }
            $b = [IO.File]::ReadAllBytes($f.FullName); $x.h = Hex $sha.ComputeHash($b)
            if ($rel -match $isText -and $b.Length -le $maxFile -and $total + $b.Length -le $maxAll) {
                if ($rel -like '*.xml') {
                    $e = if ($b.Length -gt 1 -and $b[0] -eq 0xFF -and $b[1] -eq 0xFE) { [Text.Encoding]::Unicode } elseif ($b.Length -gt 1 -and $b[0] -eq 0xFE -and $b[1] -eq 0xFF) { [Text.Encoding]::BigEndianUnicode } else { $latin }
                    $b = $e.GetBytes([regex]::Replace($e.GetString($b), '(?i)(cpassword\s*=\s*)("[^"]+"|''[^'']+'')', '$1"***"'))
                }
                $total += $b.Length; $x.d = [Convert]::ToBase64String($b)
            }
            $files += $x
        }
    }
    , $files
}
function Send-Gpo($g, [string]$reason, $files) {
    $json = ConvertTo-Json @{ path = $g.Path; files = @($files) } -Depth 4 -Compress
    $m = New-Object IO.MemoryStream; $z = New-Object IO.Compression.GZipStream $m, ([IO.Compression.CompressionMode]::Compress); $b = [Text.Encoding]::UTF8.GetBytes($json); $z.Write($b, 0, $b.Length); $z.Close()
    $text = [Convert]::ToBase64String($m.ToArray()); $parts = [Math]::Max(1, [Math]::Ceiling($text.Length / $chunk)); $id = [guid]::NewGuid().ToString()
    for ($i = 0; $i -lt $parts; $i++) {
        $e = New-Object Diagnostics.EventInstance 9101, 0, ([Diagnostics.EventLogEntryType]::Information)
        [Diagnostics.EventLog]::WriteEvent($log, $e, [object[]]@("GPO $($g.Name): $reason, część $($i + 1) z $parts", $id, "$($i + 1)", "$parts", $g.Dn, $g.Name, $reason, "$($g.AdVersion)", "$($g.FileVersion)", $text.Substring($i * $chunk, [Math]::Min($chunk, $text.Length - $i * $chunk))))
    }
}

$state = @{}; $first = $true
if (Test-Path $stateFile) { try { (Get-Content $stateFile -Raw -Encoding UTF8 | ConvertFrom-Json).psobject.Properties | ForEach-Object { $state[$_.Name] = @{ hash = $_.Value.hash; time = $_.Value.time; pending = $_.Value.pending; name = $_.Value.name; dn = $_.Value.dn } }; $first = $false } catch { $state = @{} } }
$base = "CN=Policies,CN=System,$($dom.GetDirectoryEntry().distinguishedName)"
$s = New-Object DirectoryServices.DirectorySearcher ([ADSI]"LDAP://$fqdn/$base"), '(objectClass=groupPolicyContainer)', @('name', 'displayName', 'versionNumber', 'gPCFileSysPath', 'distinguishedName'); $s.PageSize = 500
$found = $s.FindAll(); $seen = @{}; $now = (Get-Date).ToUniversalTime()
function Prop($r, [string]$n) { $v = $r.Properties[$n.ToLowerInvariant()]; if ($v.Count) { "$($v[0])" } else { '' } }
foreach ($r in $found) {
    $id = (Prop $r 'name').ToUpperInvariant(); $seen[$id] = 1
    if ($id -notmatch '^\{[0-9A-F-]{36}\}$') { continue }
    try {
        $files = Read-Gpo "$root\$id"; $ini = $files | Where-Object { $_.p -eq 'GPT.INI' -and $_.d } | Select-Object -First 1
        $fv = if ($ini -and $latin.GetString([Convert]::FromBase64String($ini.d)) -match '(?im)^\s*Version\s*=\s*(\d+)') { $Matches[1] } else { '-1' }
        $g = @{ Dn = (Prop $r 'distinguishedName'); Name = (Prop $r 'displayName'); AdVersion = (Prop $r 'versionNumber'); FileVersion = $fv; Path = (Prop $r 'gPCFileSysPath') }
        $h = Hex $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes((@($g.AdVersion, $g.Path) + @($files | ForEach-Object { "$($_.p)|$($_.h)" })) -join "`n"))
        $old = $state[$id]
        if ($old -and $old.hash -eq $h -and ($now - [datetime]::Parse($old.time, [Globalization.CultureInfo]::InvariantCulture, 'RoundtripKind')).TotalDays -lt 30) { $old.pending = $null; continue }
        # edytor zapisuje pliki i numer wersji osobno, więc zmianę bierzemy dopiero, gdy przez dwa przebiegi wygląda tak samo
        if (-not $first -and -not $old) { $state[$id] = $old = @{ hash = ''; time = $now.ToString('o'); pending = $null; name = $g.Name; dn = $g.Dn } }
        if ($old -and $old.hash -ne $h -and $old.pending -ne $h) { $old.pending = $h; continue }
        Send-Gpo $g $(if ($first) { 'baseline' } elseif (-not $old.hash) { 'new' } elseif ($old.hash -eq $h) { 'baseline' } else { 'changed' }) $files
        $state[$id] = @{ hash = $h; time = $now.ToString('o'); pending = $null; name = $g.Name; dn = $g.Dn }
    } catch { Write-EventLog -LogName $log -Source $log -EventId 9109 -EntryType Error -Message "GPO ${id}: $_" }
}
foreach ($id in @($state.Keys | Where-Object { -not $seen[$_] })) {
    if (-not $state[$id].hash) { $state.Remove($id); continue }
    Send-Gpo @{ Dn = $state[$id].dn; Name = $state[$id].name; AdVersion = ''; FileVersion = ''; Path = '' } 'deleted' @(); $state.Remove($id)
}
[IO.File]::WriteAllText("$stateFile.tmp", (ConvertTo-Json $state -Depth 3 -Compress), (New-Object Text.UTF8Encoding $false)); Move-Item "$stateFile.tmp" $stateFile -Force
