<# Certyfikat z Enterprise CA dla maszyny spoza jej lasu. Klucz prywatny powstaje na tej maszynie, nie da się go wyeksportować i nigdy jej nie opuszcza.
   1. na maszynie:      cert-wniosek.ps1 -New -Name SERWER.domena -Dir C:\cert
   2. w lesie z CA, jako Domain Admin:  certreq -submit -config "<serwer CA>\<nazwa CA>" -attrib "CertificateTemplate:ADMonitoringKomputer" wniosek.req cert.cer
   -Tpm: klucz w układzie TPM (Microsoft Platform Crypto Provider, RSA 2048); nie da się go skopiować nawet z prawami administratora.
   3. na maszynie:      cert-wniosek.ps1 -Accept -Dir C:\cert   (w katalogu cert.cer oraz ca.crt) #>
param([switch]$New, [switch]$Accept, [switch]$Tpm, [string]$Name, [Parameter(Mandatory)][string]$Dir)
$ErrorActionPreference = 'Stop'
try {
    New-Item -ItemType Directory -Force $Dir | Out-Null
    if ($New) {
        $san = if ($Name -like '*.*') { "[Extensions]`r`n2.5.29.17 = `"{text}`"`r`n_continue_ = `"dns=$Name`"`r`n" } else { '' }
        $inf = "[Version]`r`nSignature=`"`$Windows NT`$`"`r`n[NewRequest]`r`nSubject=`"CN=$Name`"`r`nKeyLength=$(if ($Tpm) { 2048 } else { 3072 })`r`nExportable=FALSE`r`nMachineKeySet=TRUE`r`nProviderName=`"$(if ($Tpm) { 'Microsoft Platform Crypto Provider' } else { 'Microsoft Software Key Storage Provider' })`"`r`nKeyAlgorithm=RSA`r`nHashAlgorithm=SHA256`r`nRequestType=PKCS10`r`n$san"
        Set-Content "$Dir\wniosek.inf" $inf -Encoding ASCII; Remove-Item "$Dir\wniosek.req" -ErrorAction SilentlyContinue
        $o = certreq -new -machine -q "$Dir\wniosek.inf" "$Dir\wniosek.req"; if ($LASTEXITCODE) { throw ($o -join ' ') }
        "wniosek dla $Name gotowy"
    }
    if ($Accept) {
        $ca = Import-Certificate "$Dir\ca.crt" -CertStoreLocation Cert:\LocalMachine\Root
        $o = certreq -accept -machine -q "$Dir\cert.cer"; if ($LASTEXITCODE) { throw ($o -join ' ') }
        $t = (New-Object Security.Cryptography.X509Certificates.X509Certificate2 "$Dir\cert.cer").Thumbprint; $c = Get-Item "Cert:\LocalMachine\My\$t"
        "$($c.Subject), wystawca $($c.Issuer), ważny do $($c.NotAfter.ToString('yyyy-MM-dd')), klucz: $($c.HasPrivateKey), $t"
        certutil -verify -urlfetch "$Dir\cert.cer" | Select-String 'revocation check|ERROR|Cannot' | Select-Object -First 3 | ForEach-Object { "$_".Trim() }
    }
    exit 0
} catch { "BŁĄD: $_ (linia $($_.InvocationInfo.ScriptLineNumber))"; exit 1 }
