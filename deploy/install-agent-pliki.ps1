<# Serwery plików, krok 4, na serwerze WEC: usługa ADMonitoringFiles. Ten sam program co ADMonitoringAgent, ale osobna usługa, katalog, dziennik i kolejka,
   z niższym priorytetem: awaria albo zaległości z plików nie wpływają na zbieranie zdarzeń z AD. Przedtem uruchom pliki-wec.ps1.
   Konto: to samo gMSA co agenta albo osobne; tylko odczyt dziennika, bez praw administratora. #>
param([Parameter(Mandatory)][string]$Zip, [Parameter(Mandatory)][string]$Account, [string]$Settings = '', [string]$LogDir = 'D:\WEC-Pliki', [string]$Dir = 'D:\ADMonitoring\agent-pliki', [string]$Data = 'D:\ADMonitoring\files-data')
. "$PSScriptRoot\common.ps1"
try {
    if (-not ((wevtutil el) -contains 'ADMonitoring-Files/Operational')) { throw 'nie ma dziennika ADMonitoring-Files/Operational; najpierw uruchom pliki-wec.ps1' }
    $fqdn = [Net.Dns]::GetHostEntry('').HostName; $sid = Sid $Account
    Expand-App $Zip $Dir 'ADMonitoringFiles'
    if ($Settings) { Copy-Item $Settings "$Dir\appsettings.Production.json" -Force }
    if (-not (Test-Path "$Dir\appsettings.Production.json")) { throw 'brak ustawień: podaj -Settings (wystarczy ten sam plik co dla agenta)' }
    icacls $Dir /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' "*${sid}:(OI)(CI)RX" | Out-Null
    Set-PrivateDir $Data $Account 'M'; icacls $LogDir /grant "*${sid}:(OI)(CI)RX" | Out-Null
    $g = (Get-LocalGroup -SID S-1-5-32-573).Name
    if (-not (Get-LocalGroupMember $g -ErrorAction SilentlyContinue | Where-Object { $_.SID.Value -eq $sid })) { Add-LocalGroupMember $g -Member $Account }
    Grant-CertKey $fqdn $Account; Add-EventSource ADMonitoringFiles
    Set-GmsaService 'ADMonitoringFiles' 'ADMonitoring - WEC File Servers' "`"$Dir\ADMonitoring.Agent.exe`" files" $Account
    Start-Service ADMonitoringFiles; Start-Sleep 10
    "usługa: $((Get-Service ADMonitoringFiles).Status)"; Show-Events ADMonitoringFiles
    exit 0
} catch { "BŁĄD: $_ (linia $($_.InvocationInfo.ScriptLineNumber))"; exit 1 }
