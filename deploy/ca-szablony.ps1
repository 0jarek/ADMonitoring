<# Uruchomić jako Enterprise Admin w lesie z Enterprise CA. Tworzy dwa szablony i publikuje je na CA:
   - ADMonitoring-Komputer: TLS serwera i klienta (WEF, agent, panel)
   - ADMonitoring-Sync: tylko uwierzytelnianie klienta, dla synchronizacji katalogu
   Nazwę podaje wnioskodawca (maszyny z domen bez zaufania), dlatego prawo Enroll mają WYŁĄCZNIE Domain Admins i Enterprise Admins.
   Nadanie go komukolwiek innemu pozwoliłoby tej osobie podszyć się pod dowolny komputer lub konto. #>
param([Parameter(Mandatory)][string]$CaConfig)
$ErrorActionPreference = 'Stop'
try {
    Import-Module ActiveDirectory
    $cfg = (Get-ADRootDSE).configurationNamingContext; $base = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg"; $oidBase = "CN=OID,CN=Public Key Services,CN=Services,$cfg"
    $root = (Get-ADObject $oidBase -Properties 'msPKI-Cert-Template-OID').'msPKI-Cert-Template-OID'
    function Days([int]$d) { [BitConverter]::GetBytes([int64](-864000000000 * $d)) }
    foreach ($t in @(
        @{ Cn = 'ADMonitoringKomputer'; Name = 'ADMonitoring-Komputer'; Eku = '1.3.6.1.5.5.7.3.1', '1.3.6.1.5.5.7.3.2'; Ku = 0xA0 },
        @{ Cn = 'ADMonitoringSync'; Name = 'ADMonitoring-Sync'; Eku = @('1.3.6.1.5.5.7.3.2'); Ku = 0x80 })) {
        $dn = "CN=$($t.Cn),$base"
        if (-not (Get-ADObject -Filter "cn -eq '$($t.Cn)'" -SearchBase $base)) {
            $r = New-Object Random; $sub = "$($r.Next(1000000, 99999999)).$($r.Next(1000000, 99999999))"; $oid = "$root.$sub"
            New-ADObject -Type 'msPKI-Enterprise-Oid' -Path $oidBase -Name "$($r.Next(1000000, 99999999)).$([guid]::NewGuid().ToString('N').ToUpper())" -DisplayName $t.Name -OtherAttributes @{ 'msPKI-Cert-Template-OID' = $oid; flags = 1 }
            New-ADObject -Type pKICertificateTemplate -Path $base -Name $t.Cn -DisplayName $t.Name -OtherAttributes @{
                flags = 0x20240; revision = 100; pKIDefaultKeySpec = 1; pKIMaxIssuingDepth = 0; pKICriticalExtensions = '2.5.29.15'
                pKIKeyUsage = [byte[]]($t.Ku, 0); pKIExpirationPeriod = [byte[]](Days 1825); pKIOverlapPeriod = [byte[]](Days 42); pKIExtendedKeyUsage = [string[]]$t.Eku
                'msPKI-RA-Signature' = 0; 'msPKI-Enrollment-Flag' = 0; 'msPKI-Private-Key-Flag' = 0x1000000; 'msPKI-Certificate-Name-Flag' = 1
                'msPKI-Minimal-Key-Size' = 2048; 'msPKI-Template-Schema-Version' = 2; 'msPKI-Template-Minor-Revision' = 1; 'msPKI-Cert-Template-OID' = $oid
                'msPKI-Certificate-Application-Policy' = [string[]]$t.Eku; pKIDefaultCSPs = '1,Microsoft RSA SChannel Cryptographic Provider' }
        }
        # Enroll tylko dla Domain Admins i Enterprise Admins
        $a = New-Object DirectoryServices.ActiveDirectorySecurity; $a.SetAccessRuleProtection($true, $false); $ds = (Get-ADDomain -Identity (Get-ADForest).RootDomain).DomainSID.Value
        $enroll = [guid]'0e10c968-78fb-11d2-90d4-00c04f79dc55'
        foreach ($s in "$ds-512", "$ds-519") { $id = New-Object Security.Principal.SecurityIdentifier $s
            $a.AddAccessRule((New-Object DirectoryServices.ActiveDirectoryAccessRule -ArgumentList @([Security.Principal.IdentityReference]$id, [DirectoryServices.ActiveDirectoryRights]'GenericRead,WriteProperty,WriteDacl,WriteOwner,Delete', [Security.AccessControl.AccessControlType]'Allow')))
            $a.AddAccessRule((New-Object DirectoryServices.ActiveDirectoryAccessRule -ArgumentList @([Security.Principal.IdentityReference]$id, [DirectoryServices.ActiveDirectoryRights]'ExtendedRight', [Security.AccessControl.AccessControlType]'Allow', $enroll))) }
        $a.AddAccessRule((New-Object DirectoryServices.ActiveDirectoryAccessRule -ArgumentList @([Security.Principal.IdentityReference](New-Object Security.Principal.SecurityIdentifier 'S-1-5-11'), [DirectoryServices.ActiveDirectoryRights]'GenericRead', [Security.AccessControl.AccessControlType]'Allow')))
        Set-Acl "AD:\$dn" $a
        # publikacja na CA
        $ca = Get-ADObject -Filter "objectClass -eq 'pKIEnrollmentService' -and cn -eq '$(($CaConfig -split '\\')[1])'" -SearchBase "CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg" -Properties certificateTemplates
        if ($ca.certificateTemplates -notcontains $t.Cn) { Set-ADObject $ca -Add @{ certificateTemplates = $t.Cn } }
        "$($t.Name): gotowy"
    }
    exit 0
} catch { "BŁĄD: $_ (linia $($_.InvocationInfo.ScriptLineNumber))"; exit 1 }
