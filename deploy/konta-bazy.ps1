<# Prawa w bazie PostgreSQL dla trzech ról, które nie są zwykłymi usługami:
     admon_maintenance  usługa utrzymania: partycje i archiwum, bez praw właściciela
     admon_owner        właściciel baz; loguje się na niego tylko konto -SchemaAccount, podczas instalacji i aktualizacji
     admon_purge        usuwanie danych i zmiana polityki (polecenie purge); logują się osoby z grupy -PurgeGroup na własnych kontach Windows, bez hasła
   Uruchom na serwerze bazy jako administrator:
     raz przy aktualizacji do 1.13, przed install-server.ps1,
     po każdej zmianie składu grupy: PostgreSQL nie zna grup AD, więc skrypt wpisuje do pg_ident.conf jej obecnych członków.
   Baza i usługi ADMonitoring stoją w tym czasie około minuty; agent trzyma eventy u siebie. #>
param([Parameter(Mandatory)][string]$SchemaAccount, [string]$PurgeGroup = '', [string]$MaintenanceAccount = '', [string]$Dir = 'D:\PostgreSQL', [string]$Data = 'D:\PostgreSQL-data')
. "$PSScriptRoot\common.ps1"
try {
    if (-not $MaintenanceAccount) { $MaintenanceAccount = (Get-CimInstance Win32_Service -Filter "Name='ADMonitoringMaintenance'").StartName; if (-not $MaintenanceAccount) { throw 'nie ma usługi ADMonitoringMaintenance; podaj -MaintenanceAccount' } }
    if (-not $PurgeGroup) { $PurgeGroup = "$(($SchemaAccount -split '\\')[0])\ADMonitoring-Czyszczenie" }
    if ((Sid $SchemaAccount) -eq (Sid $MaintenanceAccount)) { throw 'konto schematu musi być inne niż konto usługi utrzymania' }
    $people = @(Get-GroupPeople $PurgeGroup)
    $sql = "DO `$x`$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'admon_maintenance') THEN CREATE ROLE admon_maintenance; END IF; IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'admon_purge') THEN CREATE ROLE admon_purge; END IF; END `$x`$;`nALTER ROLE admon_maintenance LOGIN;`nALTER ROLE admon_purge LOGIN CONNECTION LIMIT 5 PASSWORD NULL;`n"
    Invoke-DbSuperuser $sql $Dir $Data { Set-DbAccess $Data $MaintenanceAccount $SchemaAccount $PurgeGroup $people }
    "utrzymanie: $MaintenanceAccount; schemat: $SchemaAccount"
    if ($people) { "usuwanie danych ($PurgeGroup): $($people -join ', ')" } else { "usuwanie danych ($PurgeGroup): nikt, grupa jest pusta" }
    exit 0
} catch { "BŁĄD: $_ (linia $($_.InvocationInfo.ScriptLineNumber))"; exit 1 }
