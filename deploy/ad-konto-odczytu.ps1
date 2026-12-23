<# Uruchomić na kontrolerze KAŻDEJ monitorowanej domeny jako Domain Admin.
   Zakłada zwykłe konto do odczytu katalogu. Konto:
   - nie należy do żadnej grupy poza Domain Users i nie ma żadnych uprawnień do zapisu,
   - nie ma hasła, które ktokolwiek zna (wymagana karta inteligentna = losowy skrót),
   - loguje się tylko certyfikatem, powiązanym jawnie po wystawcy i numerze seryjnym. #>
param([Parameter(Mandatory)][string]$Issuer, [Parameter(Mandatory)][string]$Serial, [string]$Name = 'svc-admonitor', [string]$Path = '')
$ErrorActionPreference = 'Stop'
try {
    Import-Module ActiveDirectory
    if (-not $Path) { $Path = (Get-ADDomain).UsersContainer }
    $s = $Serial.ToLower() -replace '[^0-9a-f]'; $rev = -join ($(for ($i = $s.Length - 2; $i -ge 0; $i -= 2) { $s.Substring($i, 2) }))
    $map = "X509:<I>$Issuer<SR>$rev"
    if (-not (Get-ADUser -Filter "sAMAccountName -eq '$Name'")) {
        $b = New-Object byte[] 48; $r = [Security.Cryptography.RandomNumberGenerator]::Create(); $r.GetBytes($b)
        New-ADUser -Name $Name -SamAccountName $Name -Path $Path -Enabled $true -AccountPassword (ConvertTo-SecureString ([Convert]::ToBase64String($b) + 'aA1!') -AsPlainText -Force) `
            -Description 'ADMonitoring: tylko odczyt katalogu, logowanie certyfikatem z serwera WEC' -KerberosEncryptionType AES128, AES256
    }
    Set-ADUser $Name -SmartcardLogonRequired $true -AccountNotDelegated $true -CannotChangePassword $true -Replace @{ altSecurityIdentities = $map }
    $u = Get-ADUser $Name -Properties altSecurityIdentities, MemberOf, SmartcardLogonRequired
    "$($u.DistinguishedName) | grupy: $($u.MemberOf.Count) | $($u.altSecurityIdentities) | karta wymagana: $($u.SmartcardLogonRequired)"
    "LDAPS na tym DC: $([bool](Get-NetTCPConnection -State Listen -LocalPort 636 -ErrorAction SilentlyContinue))"
    exit 0
} catch { "BŁĄD: $_ (linia $($_.InvocationInfo.ScriptLineNumber))"; exit 1 }
