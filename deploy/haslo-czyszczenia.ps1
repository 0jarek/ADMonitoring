<# Ustawia hasło roli admon_purge, na której działa polecenie „ADMonitoring.Server.exe purge” (usuwanie danych i zmiana polityki retencji).
   Uruchom na serwerze bazy PostgreSQL po zainstalowaniu serwera ADMonitoring; ponowne uruchomienie zmienia hasło.
   Domyślnie hasło powstaje losowo i jest pokazane raz. -Ask: wpiszesz własne (co najmniej 16 znaków ASCII).
   Zapisz je w sejfie haseł. Najlepiej, gdy zna je ktoś inny niż administrator serwera: wtedy usunięcie danych wymaga obu osób.
   Baza i usługi ADMonitoring stoją w tym czasie około minuty; agent trzyma eventy u siebie. #>
param([switch]$Ask, [string]$Dir = 'D:\PostgreSQL', [string]$Data = 'D:\PostgreSQL-data')
. "$PSScriptRoot\common.ps1"
$bin = "$Dir\pgsql\bin"; $tmp = "$Data\czyszczenie"; $started = $false; $deps = @()
$id = [Security.Principal.WindowsIdentity]::GetCurrent(); $me = "*$($id.User.Value)"
try {
    if ($Ask) {
        $s = Read-Host 'Nowe hasło admon_purge' -AsSecureString; $s2 = Read-Host 'Powtórz' -AsSecureString
        $pw = (New-Object Net.NetworkCredential '', $s).Password; if ($pw -cne (New-Object Net.NetworkCredential '', $s2).Password) { throw 'hasła się różnią' }
        if ($pw -notmatch '^[\x21-\x7e]{16,128}$') { throw 'hasło musi mieć od 16 do 128 znaków ASCII bez spacji' }
    } else {
        $abc = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789'; $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $pw = ''; $b = New-Object byte[] 1
        while ($pw.Length -lt 28) { $rng.GetBytes($b); if ($b[0] -lt 224) { $pw += $abc[$b[0] % 56] } }
    }
    $deps = @(Get-Service ADMonitoringDB -DependentServices | Where-Object Status -eq 'Running')
    Stop-Service ADMonitoringDB -Force
    icacls $Data /grant "${me}:(OI)(CI)F" /T /C /Q | Out-Null; icacls $Dir /grant "${me}:(OI)(CI)RX" /T /C /Q | Out-Null
    # superużytkownik jest dostępny tylko teraz, tylko z tego komputera i tylko dla osoby, która uruchomiła skrypt
    New-Item -ItemType Directory -Force $tmp | Out-Null; $enc = New-Object Text.UTF8Encoding $false; $u = $id.Name -split '\\'
    $realm = (Get-CimInstance Win32_ComputerSystem).Domain
    [IO.File]::WriteAllText("$tmp\hba.conf", "host postgres postgres 127.0.0.1/32 sspi map=me include_realm=1`n", $enc)
    [IO.File]::WriteAllText("$tmp\ident.conf", (@($u[0], $realm, $realm.ToUpper(), $env:USERDNSDOMAIN) | Where-Object { $_ } | Select-Object -Unique | ForEach-Object { "me `"$($u[1])@$_`" postgres`n" }) -join '', $enc)
    $f = $tmp -replace '\\', '/'
    Start-Process "$bin\pg_ctl.exe" -ArgumentList "start -w -D `"$Data`" -l `"$tmp\start.log`" -o `"-p 55432 -c listen_addresses=127.0.0.1 -c logging_collector=off -c hba_file=$f/hba.conf -c ident_file=$f/ident.conf`"" -WindowStyle Hidden
    $started = $true
    for ($i = 0; $i -lt 60; $i++) { & "$bin\pg_isready.exe" -q -h 127.0.0.1 -p 55432; if ($LASTEXITCODE -eq 0) { break }; Start-Sleep 1 }
    # hasło idzie wejściem standardowym, nie w wierszu poleceń; skrót SCRAM liczy serwer
    $q = $pw -replace "'", "''"
    $sql = "SET password_encryption = 'scram-sha-256';`nDO `$x`$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'admon_purge') THEN CREATE ROLE admon_purge; END IF; END `$x`$;`nALTER ROLE admon_purge LOGIN CONNECTION LIMIT 5 PASSWORD '$q';`n"
    $OutputEncoding = [Text.Encoding]::ASCII; $ErrorActionPreference = 'Continue'
    $out = $sql | & "$bin\psql.exe" -X -q -h 127.0.0.1 -p 55432 -U postgres -d postgres -v ON_ERROR_STOP=1 2>&1 | Out-String; $rc = $LASTEXITCODE; $ErrorActionPreference = 'Stop'
    if ($rc) { throw "psql kod ${rc}: $out" }
    $hba = [IO.File]::ReadAllText("$Data\pg_hba.conf"); if ($hba -notmatch '(?m)\sadmon_purge\s') { [IO.File]::WriteAllText("$Data\pg_hba.conf", $hba.TrimEnd() + "`nhost admonitoring,admonitoring_archive admon_purge samehost scram-sha-256`n", $enc) }
    $ok = $true
} catch { "BŁĄD: $_ (linia $($_.InvocationInfo.ScriptLineNumber))"; $ok = $false }
finally {
    $ErrorActionPreference = 'Continue'
    if ($started) { & "$bin\pg_ctl.exe" stop -w -m fast -D $Data 2>&1 | Out-Null }
    if (Test-Path $tmp) { Remove-Item $tmp -Recurse -Force }
    icacls $Data /remove:g $me /T /C /Q | Out-Null; icacls $Dir /remove:g $me /T /C /Q | Out-Null
    Start-Service ADMonitoringDB; Start-Sleep 3; $deps | ForEach-Object { Start-Service $_.Name }
}
"usługi: $((@('ADMonitoringDB') + $deps.Name | Select-Object -Unique | ForEach-Object { "$_ $((Get-Service $_).Status)" }) -join ', ')"
if (-not $ok) { exit 1 }
if ($Ask) { 'Hasło admon_purge ustawione.' } else { "Hasło admon_purge (pokazane tylko teraz): $pw" }
exit 0
