<# Serwer ADMonitoring: trzy usługi z jednego programu, każda na własnym koncie gMSA.
     ADMonitoringMaintenance  partycje i archiwum; niczego nie usuwa (do tego służy polecenie purge)
     ADMonitoringIngest       odbiór od agenta, port 8443 (tylko certyfikat agenta i tylko jego adres)
     ADMonitoringPanel        panel WWW, port 443
   Czwarta, ADMonitoringSchema (konto -SchemaAccount, właściciel baz), nie działa na stałe: ten skrypt uruchamia ją raz, żeby założyć albo zaktualizować schemat.
   -Settings: plik z ustawieniami tej instalacji, kopiowany jako appsettings.Production.json (zostaje przy aktualizacjach). #>
param([Parameter(Mandatory)][string]$Zip, [Parameter(Mandatory)][string]$IngestAccount, [Parameter(Mandatory)][string]$PanelAccount, [Parameter(Mandatory)][string]$MaintenanceAccount, [Parameter(Mandatory)][string]$SchemaAccount,
      [Parameter(Mandatory)][string]$AgentIp, [string]$Settings = '', [string]$Dir = 'D:\ADMonitoring\server', [string]$Data = 'D:\ADMonitoring\panel-data')
. "$PSScriptRoot\common.ps1"
try {
    if ((Sid $SchemaAccount) -eq (Sid $MaintenanceAccount)) { throw 'konto schematu musi być inne niż konto usługi utrzymania' }
    $fqdn = [Net.Dns]::GetHostEntry('').HostName
    $svc = @(@('ADMonitoringMaintenance', 'ADMonitoring - Maintenance', 'maintenance', $MaintenanceAccount), @('ADMonitoringIngest', 'ADMonitoring - Event Ingest', 'ingest', $IngestAccount), @('ADMonitoringPanel', 'ADMonitoring - Web Panel', 'panel', $PanelAccount))
    Expand-App $Zip $Dir (@($svc | ForEach-Object { $_[0] }) + 'ADMonitoringSchema')
    if ($Settings) { Copy-Item $Settings "$Dir\appsettings.Production.json" -Force }
    if (-not (Test-Path "$Dir\appsettings.Production.json")) { 'UWAGA: brak appsettings.Production.json, działają wartości przykładowe z appsettings.json' }
    icacls $Dir /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' "*$(Sid $IngestAccount):(OI)(CI)RX" "*$(Sid $PanelAccount):(OI)(CI)RX" "*$(Sid $MaintenanceAccount):(OI)(CI)RX" "*$(Sid $SchemaAccount):(OI)(CI)RX" | Out-Null
    Set-PrivateDir $Data $PanelAccount 'M'
    Grant-CertKey $fqdn $IngestAccount; Grant-CertKey $fqdn $PanelAccount
    foreach ($r in @(@('ADMonitoring-Panel', 443, 'Any'), @('ADMonitoring-Ingest', 8443, $AgentIp))) {
        Remove-NetFirewallRule -Name $r[0] -ErrorAction SilentlyContinue
        New-NetFirewallRule -Name $r[0] -DisplayName $r[0] -Direction Inbound -Protocol TCP -LocalPort $r[1] -RemoteAddress $r[2] -Action Allow -Profile Any | Out-Null
    }
    $dep = if (Get-Service ADMonitoringDB -ErrorAction SilentlyContinue) { 'ADMonitoringDB' } else { '' }
    Add-EventSource 'ADMonitoringSchema'; Set-GmsaService 'ADMonitoringSchema' 'ADMonitoring - Schema update (runs only during setup)' "`"$Dir\ADMonitoring.Server.exe`" schema" $SchemaAccount $dep
    sc.exe config ADMonitoringSchema start= demand | Out-Null; sc.exe failure ADMonitoringSchema reset= 0 actions= '""' | Out-Null
    Invoke-Schema
    foreach ($s in $svc) {
        Add-EventSource $s[0]
        Set-GmsaService $s[0] $s[1] "`"$Dir\ADMonitoring.Server.exe`" $($s[2])" $s[3] $dep
        Start-Service $s[0]; Start-Sleep 8
    }
    Start-Sleep 8
    foreach ($s in $svc) { "$($s[0]): $((Get-Service $s[0]).Status)"; Show-Events $s[0] }
    Get-NetTCPConnection -State Listen -LocalPort 443, 8443 -ErrorAction SilentlyContinue | ForEach-Object { "port $($_.LocalPort) słucha" }
    exit 0
} catch { "BŁĄD: $_ (linia $($_.InvocationInfo.ScriptLineNumber))"; exit 1 }
