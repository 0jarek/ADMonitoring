<# Serwery plików, krok 3, na serwerze WEC: osobny dziennik „ADMonitoring-Files/Operational” i subskrypcja, która odsiewa zbędne zdarzenia już na serwerze plików.
   Osobny dziennik sprawia, że ruch z plików nie wypiera ani nie opóźnia zdarzeń z AD. Uruchom jako administrator; ponowne uruchomienie zmienia ustawienia i nie gubi pozycji źródeł.
   Serwery plików wskaż jednym ze sposobów, takim samym jak w istniejących subskrypcjach:
     -Group 'FIRMA\Serwery-Plikow'                        grupa z kontami komputerów (Kerberos)
     -Subjects 'FS01.firma.pl,FS02.firma.pl' -CaThumb ... nazwy z certyfikatów i odcisk SHA-1 CA (HTTPS)
   Serwer plików musi mieć ustawiony adres WEC (Subscription Manager) i NETWORK SERVICE w grupie Event Log Readers, tak jak kontrolery.
   -Remove usuwa subskrypcję i kanał; pliki dziennika zostają. #>
param([string]$Group = '', [string]$Subjects = '', [string]$CaThumb = '', [string]$Id = 'ADMonitoring-Pliki', [string]$Dir = 'D:\WEC-Pliki', [int]$ChunkMB = 512, [int]$ArchiveDays = 7, [switch]$Remove)
$ErrorActionPreference = 'Stop'
$prov = 'ADMonitoring-Files'; $ch = "$prov/Operational"; $guid = [guid]'6f0d3f0e-7a55-4e0b-9a51-5a0f3c1f6b21'; $man = "$Dir\ADMonitoring-Files.man"; $dll = "$Dir\ADMonitoring-Files.dll"; $task = 'ADMonitoring-Pliki-Archiwa'
$enc = New-Object Text.UTF8Encoding $false
function Run([string]$c) { $o = cmd /c "$c 2>&1"; if ($LASTEXITCODE) { throw "$c -> kod ${LASTEXITCODE}: $o" }; $o }

# WEC przyjmuje tylko kanał z manifestem, a system szuka jego opisu w bibliotece (zasób WEVT_TEMPLATE). Zwykle robi to mc.exe z Windows SDK; tu powstaje na miejscu.
function U32([uint32[]]$v) { $v | ForEach-Object { [BitConverter]::GetBytes($_) } }
function Ascii([string]$s) { [Text.Encoding]::ASCII.GetBytes($s) }
function Name([string]$s) { $b = [Text.Encoding]::Unicode.GetBytes($s + "`0"); while (($b.Length + 4) % 4) { $b += 0 }; (U32 ($b.Length + 4)) + $b }
function New-ChannelDll([string]$To) {
    $none = [uint32]::MaxValue; $at = 0x74
    $n = Name $ch; $body = (Ascii 'CHAN') + (U32 (28 + $n.Length), 1, 0, ($at + 28), 16, $none) + $n; $pos = $at + $body.Length
    $n = Name $prov; $prva = $pos; $body += (Ascii 'PRVA') + (U32 (20 + $n.Length), 1, 0x10000001, ($pos + 20)) + $n; $pos = $at + $body.Length
    $o = @{}; foreach ($s in 'OPCO', 'LEVL', 'TASK', 'KEYW') { $o[$s] = $pos; $body += (Ascii $s) + (U32 0, 0); $pos += 12 }
    $o.TTBL = $pos; $body += (Ascii 'TTBL') + (U32 12, 0); $pos += 12; $o.EVNT = $pos; $body += (Ascii 'EVNT') + (U32 16, 0, 0); $pos += 16
    $res = [byte[]]((Ascii 'CRIM') + (U32 $pos, 0x00010005, 1) + $guid.ToByteArray() + (U32 0x24) + (Ascii 'WEVT') + (U32 ($pos - 0x24), $none, 8, 5, $at, 7, $o.TTBL, 13, $prva, 2, $o.OPCO, 0, $o.LEVL, 1, $o.TASK, 3, $o.KEYW, 4, $o.EVNT) + $body)
    $tmp = Join-Path $env:TEMP "admon-$([guid]::NewGuid().ToString('N')).dll"
    Add-Type -TypeDefinition 'public static class ADMonitoringFilesChannel { }' -OutputAssembly $tmp -OutputType Library
    Add-Type -Namespace ADMonitoringRes -Name Api -MemberDefinition '[DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)] public static extern System.IntPtr BeginUpdateResource(string f, bool d); [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)] public static extern bool UpdateResource(System.IntPtr h, string t, System.IntPtr n, ushort l, byte[] d, int c); [DllImport("kernel32", SetLastError = true)] public static extern bool EndUpdateResource(System.IntPtr h, bool d);'
    $h = [ADMonitoringRes.Api]::BeginUpdateResource($tmp, $false)
    if ($h -eq [IntPtr]::Zero -or -not [ADMonitoringRes.Api]::UpdateResource($h, 'WEVT_TEMPLATE', [IntPtr]1, 1033, $res, $res.Length) -or -not [ADMonitoringRes.Api]::EndUpdateResource($h, $false)) { throw 'nie udało się zapisać opisu kanału' }
    Move-Item $tmp $To -Force
}

try {
    if ($Remove) {
        if ((wecutil es) -contains $Id) { Run "wecutil ds $Id" | Out-Null }
        if (Test-Path $man) { Run "wevtutil um `"$man`"" | Out-Null }
        Unregister-ScheduledTask $task -Confirm:$false -ErrorAction SilentlyContinue
        "usunięto subskrypcję i kanał; dzienniki zostały w $Dir"; exit 0
    }
    if (-not $Group -and -not ($Subjects -and $CaThumb)) { throw 'podaj -Group albo -Subjects i -CaThumb' }
    New-Item $Dir -ItemType Directory -Force | Out-Null
    icacls $Dir /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' 'NT SERVICE\EventLog:(OI)(CI)F' '*S-1-5-32-573:(OI)(CI)RX' | Out-Null
    if (-not ((wevtutil el) -contains $ch)) {
        New-ChannelDll $dll
        $m = "<?xml version=`"1.0`" encoding=`"UTF-8`"?><instrumentationManifest xmlns=`"http://schemas.microsoft.com/win/2004/08/events`"><instrumentation><events><provider name=`"$prov`" guid=`"{$guid}`" symbol=`"ADMONITORING_FILES`" resourceFileName=`"$dll`" messageFileName=`"$dll`"><channels><channel name=`"$ch`" chid=`"C1`" symbol=`"C1`" type=`"Operational`" enabled=`"true`" isolation=`"Custom`" access=`"O:BAG:SYD:(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x3;;;NS)(A;;0x1;;;S-1-5-32-573)`"/></channels></provider></events></instrumentation></instrumentationManifest>"
        [IO.File]::WriteAllText($man, $m, $enc); Run "wevtutil im `"$man`"" | Out-Null; 'kanał utworzony'
    }
    # pełny plik przechodzi do archiwum, a nie jest nadpisywany: agent doczyta zaległości także po dłuższej przerwie
    Run "wevtutil sl $ch /e:true `"/lfn:$Dir\ADMonitoring-Files.evtx`" /ms:$($ChunkMB * 1MB) /rt:true /ab:true" | Out-Null

    $file = "Data[@Name='ObjectType']='File'"
    $sel = "*[System[(EventID=4659 or EventID=4663 or EventID=4670 or EventID=4907)] and EventData[$file]]",
           "*[System[(EventID=4656)] and EventData[$file and Data[@Name='AccessReason']='-']]",                 # utworzenie pliku
           "*[System[(EventID=4656) and band(Keywords,4503599627370496)] and EventData[$file]]",                # odmowa dostępu
           '*[System[(EventID=4660 or EventID=5140 or EventID=5142 or EventID=5143 or EventID=5144 or EventID=1102)]]'
    $sup = "*[System[(EventID=4663)] and EventData[Data[@Name='AccessMask']='0x1' and Data[@Name='SubjectUserSid']='S-1-5-18']]", "*[System[(EventID=5140)] and EventData[Data[@Name='ShareName']='\\*\IPC$']]"
    $q = ($sel | ForEach-Object { "<Select Path=`"Security`">$_</Select>" }) + ($sup | ForEach-Object { "<Suppress Path=`"Security`">$_</Suppress>" }) -join ''
    $sddl = if ($Group) { "O:NSG:BAD:P(A;;GA;;;$((New-Object Security.Principal.NTAccount $Group).Translate([Security.Principal.SecurityIdentifier]).Value))S:" } else { 'O:NSG:BAD:P(A;;GA;;;NS)S:' }
    $non = if ($Subjects) { "<AllowedSourceNonDomainComputers><AllowedIssuerCAList><IssuerCA>$CaThumb</IssuerCA></AllowedIssuerCAList><AllowedSubjectList>$(($Subjects -split '\s*,\s*' | ForEach-Object { "<Subject>$_</Subject>" }) -join '')</AllowedSubjectList></AllowedSourceNonDomainComputers>" } else { '' }
    $xml = "<?xml version=`"1.0`" encoding=`"UTF-8`"?><Subscription xmlns=`"http://schemas.microsoft.com/2006/03/windows/events/subscription`"><SubscriptionId>$Id</SubscriptionId><SubscriptionType>SourceInitiated</SubscriptionType><Description>ADMonitoring: serwery plikow</Description><Enabled>true</Enabled><Uri>http://schemas.microsoft.com/wbem/wsman/1/windows/EventLog</Uri><ConfigurationMode>Custom</ConfigurationMode><Delivery Mode=`"Push`"><Batching><MaxItems>500</MaxItems><MaxLatencyTime>5000</MaxLatencyTime></Batching><PushSettings><Heartbeat Interval=`"900000`"/></PushSettings></Delivery><Query><![CDATA[<QueryList><Query Id=`"0`">$q</Query></QueryList>]]></Query><ReadExistingEvents>true</ReadExistingEvents><TransportName>$(if ($Subjects) { 'https' } else { 'http' })</TransportName><ContentFormat>Events</ContentFormat><Locale Language=`"en-US`"/><LogFile>$ch</LogFile>$non<AllowedSourceDomainComputers>$sddl</AllowedSourceDomainComputers></Subscription>"
    $f = "$Dir\subskrypcja.xml"; [IO.File]::WriteAllText($f, $xml, $enc)
    # ss zmienia istniejącą subskrypcję bez kasowania pozycji źródeł
    if ((wecutil es) -contains $Id) { Run "wecutil ss `"/c:$f`"" | Out-Null } else { Run "wecutil cs `"$f`"" | Out-Null }
    $act = New-ScheduledTaskAction -Execute powershell.exe -Argument "-NoProfile -Command `"Get-ChildItem '$Dir' -Filter 'Archive-ADMonitoring-Files*.evtx' | Where-Object LastWriteTime -lt (Get-Date).AddDays(-$ArchiveDays) | Remove-Item -Force`""
    Register-ScheduledTask $task -Action $act -Trigger (New-ScheduledTaskTrigger -Daily -At 02:30) -User SYSTEM -RunLevel Highest -Settings (New-ScheduledTaskSettingsSet -StartWhenAvailable) -Force | Out-Null
    "subskrypcja ${Id}: $(((wecutil gr $Id) -match 'LastError' | Select-Object -First 1).Trim()); archiwa dziennika starsze niż $ArchiveDays dni usuwa zadanie $task"
    exit 0
} catch { "BŁĄD: $_ (linia $($_.InvocationInfo.ScriptLineNumber))"; exit 1 }
