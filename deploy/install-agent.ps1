<# Agent na serwerze WEC. Konto: gMSA z prawem odczytu dziennika Forwarded Events i archiwów, bez praw administratora. #>
param([Parameter(Mandatory)][string]$Zip, [Parameter(Mandatory)][string]$Account, [string]$ArchiveDir = 'D:\WEC', [string]$SyncName = 'ADMonitoring-Sync', [string]$Settings = '', [string]$Dir = 'D:\ADMonitoring\agent', [string]$Data = 'D:\ADMonitoring\agent-data')
. "$PSScriptRoot\common.ps1"
try {
    $fqdn = [Net.Dns]::GetHostEntry('').HostName; $sid = Sid $Account
    Expand-App $Zip $Dir 'ADMonitoringAgent'
    if ($Settings) { Copy-Item $Settings "$Dir\appsettings.Production.json" -Force }   # ustawienia tej instalacji, zostają przy aktualizacjach
    icacls $Dir /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' "*${sid}:(OI)(CI)RX" | Out-Null
    Set-PrivateDir $Data $Account 'M'
    icacls $ArchiveDir /grant "*${sid}:(OI)(CI)RX" | Out-Null
    $g = (Get-LocalGroup -SID S-1-5-32-573).Name
    if (-not (Get-LocalGroupMember $g -ErrorAction SilentlyContinue | Where-Object { $_.SID.Value -eq $sid })) { Add-LocalGroupMember $g -Member $Account }
    Grant-CertKey $fqdn $Account
    Add-EventSource ADMonitoringAgent
    # klucz konta synchronizacji katalogu (logowanie certyfikatem do domen)
    if (Get-ChildItem Cert:\LocalMachine\My | Where-Object Subject -eq "CN=$SyncName") { Grant-CertKey $SyncName $Account } else { "UWAGA: brak certyfikatu CN=$SyncName, synchronizacja katalogu nie zadziała" }
    Set-GmsaService 'ADMonitoringAgent' 'ADMonitoring - WEC Agent' "`"$Dir\ADMonitoring.Agent.exe`"" $Account
    Start-Service ADMonitoringAgent; Start-Sleep 15
    "usługa: $((Get-Service ADMonitoringAgent).Status)"
    Show-Events ADMonitoringAgent
    exit 0
} catch { "BŁĄD: $_ (linia $($_.InvocationInfo.ScriptLineNumber))"; exit 1 }
