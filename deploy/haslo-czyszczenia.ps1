<# Ustawia hasło roli admon_purge, na której działa polecenie „ADMonitoring.Server.exe purge” (usuwanie danych i zmiana polityki retencji).
   Uruchom na serwerze bazy PostgreSQL po zainstalowaniu serwera ADMonitoring; ponowne uruchomienie zmienia hasło.
   Domyślnie hasło powstaje losowo i jest pokazane raz. -Ask: wpiszesz własne (co najmniej 16 znaków ASCII).
   Zapisz je w sejfie haseł. Najlepiej, gdy zna je ktoś inny niż administrator serwera: wtedy usunięcie danych wymaga obu osób.
   Baza i usługi ADMonitoring stoją w tym czasie około minuty; agent trzyma eventy u siebie. #>
param([switch]$Ask, [string]$Dir = 'D:\PostgreSQL', [string]$Data = 'D:\PostgreSQL-data')
. "$PSScriptRoot\common.ps1"
try {
    if ($Ask) {
        $s = Read-Host 'Nowe hasło admon_purge' -AsSecureString; $s2 = Read-Host 'Powtórz' -AsSecureString
        $pw = (New-Object Net.NetworkCredential '', $s).Password; if ($pw -cne (New-Object Net.NetworkCredential '', $s2).Password) { throw 'hasła się różnią' }
        if ($pw -notmatch '^[\x21-\x7e]{16,128}$') { throw 'hasło musi mieć od 16 do 128 znaków ASCII bez spacji' }
    } else {
        $abc = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789'; $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $pw = ''; $b = New-Object byte[] 1
        while ($pw.Length -lt 28) { $rng.GetBytes($b); if ($b[0] -lt 224) { $pw += $abc[$b[0] % 56] } }
    }
    $q = $pw -replace "'", "''"      # skrót SCRAM liczy serwer
    $sql = "SET password_encryption = 'scram-sha-256';`nDO `$x`$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'admon_purge') THEN CREATE ROLE admon_purge; END IF; END `$x`$;`nALTER ROLE admon_purge LOGIN CONNECTION LIMIT 5 PASSWORD '$q';`n"
    Invoke-DbSuperuser $sql $Dir $Data {
        $hba = [IO.File]::ReadAllText("$Data\pg_hba.conf")
        if ($hba -notmatch '(?m)\sadmon_purge\s') { [IO.File]::WriteAllText("$Data\pg_hba.conf", $hba.TrimEnd() + "`nhost admonitoring,admonitoring_archive,admonitoring_files admon_purge samehost scram-sha-256`n", (New-Object Text.UTF8Encoding $false)) }
    }
    if ($Ask) { 'Hasło admon_purge ustawione.' } else { "Hasło admon_purge (pokazane tylko teraz): $pw" }
    exit 0
} catch { "BŁĄD: $_ (linia $($_.InvocationInfo.ScriptLineNumber))"; exit 1 }
