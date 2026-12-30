<# Dokłada bazę operacji na plikach (admonitoring_files) do istniejącej instalacji PostgreSQL z install-postgres.ps1 (nowe instalacje mają ją od razu).
   Uruchom na serwerze ADMonitoring jako administrator. Baza i usługi stoją około minuty; agent trzyma w tym czasie eventy u siebie. Ponowne uruchomienie niczego nie psuje.
   -Settings: ustawienia serwera, do których skrypt dopisze Storage:FilesConnectionString i od razu włączy obsługę plików. #>
param([string]$Settings = 'D:\ADMonitoring\server\appsettings.Production.json', [string]$Dir = 'D:\PostgreSQL', [string]$Data = 'D:\PostgreSQL-data')
. "$PSScriptRoot\common.ps1"
try {
    $sql = "SELECT 'CREATE DATABASE admonitoring_files OWNER admon_owner' WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'admonitoring_files')\gexec`nREVOKE ALL ON DATABASE admonitoring_files FROM PUBLIC;`nGRANT CONNECT ON DATABASE admonitoring_files TO admon_panel;`nGRANT CONNECT, TEMP ON DATABASE admonitoring_files TO admon_ingest;`n"
    Invoke-DbSuperuser $sql $Dir $Data {
        $hba = [IO.File]::ReadAllText("$Data\pg_hba.conf")
        $new = [regex]::Replace($hba, '(?m)^host (admonitoring\S*) (admon_ingest|admon_panel|admon_owner|admon_maintenance|admon_purge) ', { param($m) if ($m.Groups[1].Value -match 'admonitoring_files') { $m.Value } else { "host $($m.Groups[1].Value),admonitoring_files $($m.Groups[2].Value) " } })
        if ($new -ne $hba) { [IO.File]::WriteAllText("$Data\pg_hba.conf", $new, (New-Object Text.UTF8Encoding $false)) }
    }
    $j = [IO.File]::ReadAllText($Settings) | ConvertFrom-Json
    $cs = $j.Storage.ConnectionString -replace '(?i)Database=[^;]+', 'Database=admonitoring_files'
    if ($j.Storage.FilesConnectionString -ne $cs) {
        $j.Storage | Add-Member FilesConnectionString $cs -Force; [IO.File]::WriteAllText($Settings, ($j | ConvertTo-Json -Depth 10), (New-Object Text.UTF8Encoding $false))
    }
    if (Get-Service ADMonitoringSchema -ErrorAction SilentlyContinue) { Invoke-Schema }
    foreach ($s in 'ADMonitoringMaintenance', 'ADMonitoringIngest', 'ADMonitoringPanel') { if (Get-Service $s -ErrorAction SilentlyContinue) { Restart-Service $s -Force; "${s}: $((Get-Service $s).Status)" } }
    "baza admonitoring_files gotowa, ustawienie zapisane w $Settings"
    exit 0
} catch { "BŁĄD: $_ (linia $($_.InvocationInfo.ScriptLineNumber))"; exit 1 }
