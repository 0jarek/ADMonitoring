<# PostgreSQL z paczki binarnej, usługa na gMSA, logowanie wyłącznie przez Kerberos (SSPI) i tylko z tego serwera.
   Nie ma żadnych haseł. Każda usługa ma własne konto i własną rolę:
     admon_ingest tylko dopisuje, admon_panel tylko czyta eventy, admon_maintenance zakłada partycje i archiwizuje; admon_owner jest właścicielem, tylko do aktualizacji schematu.
   Dane usuwają osoby z grupy -PurgeGroup na własnych kontach; po zmianie jej składu uruchom konta-bazy.ps1.
   Superużytkownik postgres nie ma wpisu w pg_hba.conf, więc nikt się na niego nie zaloguje.
   -DbAdmin: dodatkowe konto z pełnym dostępem, tylko do diagnostyki w środowisku testowym. #>
param([Parameter(Mandatory)][string]$Zip, [Parameter(Mandatory)][string]$DbAccount, [Parameter(Mandatory)][string]$IngestAccount, [Parameter(Mandatory)][string]$PanelAccount, [Parameter(Mandatory)][string]$MaintenanceAccount, [Parameter(Mandatory)][string]$SchemaAccount, [string]$PurgeGroup = '',
      [string]$DbAdmin = '', [string]$Dir = 'D:\PostgreSQL', [string]$Data = 'D:\PostgreSQL-data')
. "$PSScriptRoot\common.ps1"
function Run([string]$exe, [string[]]$a) { $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'; $o = & $exe @a 2>&1 | Out-String; $rc = $LASTEXITCODE; $ErrorActionPreference = $old; if ($rc) { throw "$(Split-Path $exe -Leaf) kod ${rc}: $o" }; $o.Trim() }
try {
    # paczka binarna PostgreSQL nie zawiera tej biblioteki, a bez niej initdb kończy się bez komunikatu
    $vc = 'vcruntime140.dll', 'vcruntime140_1.dll', 'msvcp140.dll' | Where-Object { -not (Test-Path "$env:SystemRoot\System32\$_") }
    if ($vc) { throw "brak Visual C++ Runtime x64 ($($vc -join ', ')). Zainstaluj vc_redist.x64.exe od Microsoftu i uruchom skrypt ponownie" }
    if (-not $PurgeGroup) { $PurgeGroup = "$(($SchemaAccount -split '\\')[0])\ADMonitoring-Czyszczenie" }; $people = @(Get-GroupPeople $PurgeGroup)
    Expand-App $Zip $Dir 'ADMonitoringDB'
    $bin = "$Dir\pgsql\bin"; $fqdn = [Net.Dns]::GetHostEntry('').HostName; $realm = $env:USERDNSDOMAIN
    if (-not $realm) { $realm = (Get-CimInstance Win32_ComputerSystem).Domain.ToUpper() }; $nb = ($IngestAccount -split '\\')[0]
    # bez dziedziczenia: na dysku D: grupa Users może zwykle dopisywać pliki, a stąd startuje usługa bazy
    $me = "*$([Security.Principal.WindowsIdentity]::GetCurrent().User.Value)"
    Set-PrivateDir $Dir $DbAccount 'RX'
    if (-not (Test-Path "$Data\PG_VERSION")) {
        if (Test-Path $Data) { Remove-Item $Data -Recurse -Force }
        New-Item -ItemType Directory -Force $Data | Out-Null
        # initdb i postgres porzucają token administratora, więc bieżące konto dostaje prawa wprost (zdejmowane niżej)
        icacls $Data /grant "${me}:(OI)(CI)F" | Out-Null; icacls $Dir /grant "${me}:(OI)(CI)RX" | Out-Null; $env:LC_MESSAGES = 'C'
        Run "$bin\initdb.exe" @('-D', $Data, '-U', 'postgres', '-E', 'UTF8', '--locale-provider=builtin', '--builtin-locale=C.UTF-8', '--locale=C', '--data-checksums', '-A', 'trust') | Out-Null
        # zakładanie bazy: chwilowo dostępna tylko z 127.0.0.1 na porcie 55432
        Start-Process "$bin\pg_ctl.exe" -ArgumentList "start -w -D `"$Data`" -l `"$Data\init.log`" -o `"-p 55432 -c listen_addresses=127.0.0.1`"" -WindowStyle Hidden
        # bez -Wait: Start-Process czekałby też na sam serwer bazy
        for ($i = 0; $i -lt 60; $i++) { & "$bin\pg_isready.exe" -q -h 127.0.0.1 -p 55432; if ($LASTEXITCODE -eq 0) { break }; Start-Sleep 1 }
        $q = "CREATE ROLE admon_owner LOGIN;CREATE ROLE admon_ingest LOGIN;CREATE ROLE admon_panel LOGIN;CREATE ROLE admon_maintenance LOGIN;CREATE ROLE admon_purge LOGIN CONNECTION LIMIT 5;CREATE ROLE dbadmin NOLOGIN SUPERUSER;CREATE DATABASE admonitoring OWNER admon_owner;CREATE DATABASE admonitoring_archive OWNER admon_owner;CREATE DATABASE admonitoring_files OWNER admon_owner;REVOKE ALL ON DATABASE admonitoring, admonitoring_archive, admonitoring_files FROM PUBLIC;GRANT CONNECT ON DATABASE admonitoring, admonitoring_archive, admonitoring_files TO admon_panel;GRANT CONNECT, TEMP ON DATABASE admonitoring, admonitoring_files TO admon_ingest" + $(if ($DbAdmin) { ";ALTER ROLE dbadmin LOGIN" })
        foreach ($s in $q -split ';') { Run "$bin\psql.exe" @('-X', '-h', '127.0.0.1', '-p', '55432', '-U', 'postgres', '-d', 'postgres', '-v', 'ON_ERROR_STOP=1', '-c', "`"$s`"".Trim('"')) | Out-Null }
        Run "$bin\pg_ctl.exe" @('stop', '-w', '-D', $Data) | Out-Null
        'baza utworzona'
    }
    $ram = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1MB)
    $enc = New-Object Text.UTF8Encoding $false
    # tylko IPv4: adresów IPv6 link-local z zakresem (%6) PostgreSQL nie rozpoznaje jako samehost; z sieci port 5432 i tak blokuje zapora
    $conf = "listen_addresses = '0.0.0.0'`nport = 5432`nshared_buffers = $([int]($ram / 4))MB`neffective_cache_size = $([int]($ram / 2))MB`nmaintenance_work_mem = 128MB`nwork_mem = 16MB`nrandom_page_cost = 1.1`nwal_compression = on`nmax_wal_size = 4GB`nlog_destination = 'stderr'`nlogging_collector = on`nlog_filename = 'postgresql-%a.log'`nlog_truncate_on_rotation = on`nlog_rotation_age = 1d`ntimezone = 'UTC'`n"
    [IO.File]::WriteAllText("$Data\admonitoring.conf", $conf, $enc)
    if (-not (Select-String -Path "$Data\postgresql.conf" -Pattern 'admonitoring.conf' -Quiet)) { Add-Content "$Data\postgresql.conf" "`ninclude 'admonitoring.conf'" -Encoding ASCII }
    # tylko z tego komputera i tylko wskazane konta domenowe
    $hba = ''; $ident = ''
    foreach ($r in @(@('admon_ingest', $IngestAccount, 'admonitoring,admonitoring_files'), @('admon_panel', $PanelAccount, 'admonitoring,admonitoring_archive,admonitoring_files'))) {
        $u = ($r[1] -split '\\')[1]; $hba += "host $($r[2]) $($r[0]) samehost sspi map=$($r[0]) include_realm=1`n"; $ident += "$($r[0]) `"$u@$nb`" $($r[0])`n$($r[0]) `"$u@$realm`" $($r[0])`n"
    }
    if ($DbAdmin) { $x = $DbAdmin -split '\\'; $hba += "host all dbadmin samehost sspi map=dbadmin include_realm=1`n"; $ident += "dbadmin `"$($x[1])@$($x[0])`" dbadmin`n" }
    [IO.File]::WriteAllText("$Data\pg_hba.conf", $hba, $enc); [IO.File]::WriteAllText("$Data\pg_ident.conf", $ident, $enc)
    Set-DbAccess $Data $MaintenanceAccount $SchemaAccount $PurgeGroup $people
    icacls $Dir /remove:g $me | Out-Null; icacls $Data /remove:g $me | Out-Null
    Set-PrivateDir $Data $DbAccount 'M'; icacls "$Data\*" /reset /T /C /Q | Out-Null
    Set-GmsaService 'ADMonitoringDB' 'ADMonitoring - Database (PostgreSQL)' "`"$bin\pg_ctl.exe`" runservice -N ADMonitoringDB -D `"$Data`" -w" $DbAccount
    Restart-Service ADMonitoringDB -Force; Start-Sleep 5
    Get-Service ADMonitoringDB -DependentServices | Where-Object Name -ne 'ADMonitoringSchema' | Start-Service
    "usuwanie danych ($PurgeGroup): $(if ($people) { $people -join ', ' } else { 'nikt, grupa jest pusta' })"
    "usługa: $((Get-Service ADMonitoringDB).Status); $(Run "$bin\postgres.exe" @('--version')); host $fqdn"
    Get-Content (Get-ChildItem "$Data\log" | Sort-Object LastWriteTime | Select-Object -Last 1).FullName -Tail 4
    exit 0
} catch { "BŁĄD: $_ (linia $($_.InvocationInfo.ScriptLineNumber))"; exit 1 }
