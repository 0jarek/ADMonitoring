<# Uruchomić na kontrolerze domeny głównej KAŻDEGO lasu innego niż las z CA, jako Enterprise Admin.
   Publikuje CA jako zaufany root i w NTAuth, co jest potrzebne do logowania konta synchronizacji certyfikatem.
   UWAGA: od tej chwili ten, kto kontroluje to CA, może wystawić certyfikat logowania także do tego lasu. Chroń CA jak kontroler domeny. #>
param([Parameter(Mandatory)][string]$CaCert, [string]$RemoveSubjectLike = '')
$ErrorActionPreference = 'Stop'
try {
    Import-Module ActiveDirectory
    $c = New-Object Security.Cryptography.X509Certificates.X509Certificate2 $CaCert; $pks = "CN=Public Key Services,CN=Services,$((Get-ADRootDSE).configurationNamingContext)"
    foreach ($s in 'RootCA', 'NTAuthCA') { $o = certutil -f -dspublish $CaCert $s; if ($LASTEXITCODE) { throw ($o -join ' ') } }
    if ($RemoveSubjectLike) {
        $n = Get-ADObject "CN=NTAuthCertificates,$pks" -Properties cACertificate
        foreach ($b in @($n.cACertificate)) { $x = New-Object Security.Cryptography.X509Certificates.X509Certificate2 (, [byte[]]$b); if ($x.Subject -like $RemoveSubjectLike) { Set-ADObject $n -Remove @{ cACertificate = [byte[]]$b }; "usunięto z NTAuth: $($x.Subject)" } }
        Get-ADObject -Filter "objectClass -eq 'certificationAuthority'" -SearchBase $pks | Where-Object { "CN=$($_.Name)" -like $RemoveSubjectLike } | ForEach-Object { Remove-ADObject $_ -Confirm:$false; "usunięto root: $($_.Name)" }
    }
    $n = Get-ADObject "CN=NTAuthCertificates,$pks" -Properties cACertificate
    "NTAuth: $(($n.cACertificate | ForEach-Object { (New-Object Security.Cryptography.X509Certificates.X509Certificate2 (, [byte[]]$_)).Subject }) -join '; ')"
    exit 0
} catch { "BŁĄD: $_ (linia $($_.InvocationInfo.ScriptLineNumber))"; exit 1 }
