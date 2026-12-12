<# Uruchomić na kontrolerze domeny jako Domain Admin. Tworzy konto gMSA i ustawia SPN.
   Przykład: ad-gmsa.ps1 -Name gmsa-admon -Computer <SERWER> -Spn HTTP/<SERWER.domena>,HTTP/<SERWER>
   -LabKds: klucz KDS ważny od razu. Tylko w środowisku testowym z jednym DC; w produkcji klucz musi mieć 10 h na replikację. #>
param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Computer, [string[]]$Spn = @(), [string]$Description = 'ADMonitoring', [switch]$LabKds)
$ErrorActionPreference = 'Stop'
try {
    Import-Module ActiveDirectory
    if (-not (Get-KdsRootKey)) { if ($LabKds) { $null = Add-KdsRootKey -EffectiveTime (Get-Date).AddHours(-10) } else { $null = Add-KdsRootKey -EffectiveImmediately; 'Utworzono klucz KDS. Poczekaj 10 godzin i uruchom skrypt ponownie.'; exit 2 } }
    $d = Get-ADDomain; $pc = Get-ADComputer $Computer
    if (-not (Get-ADServiceAccount -Filter "Name -eq '$Name'")) {
        New-ADServiceAccount -Name $Name -DNSHostName "$Name.$($d.DNSRoot)" -PrincipalsAllowedToRetrieveManagedPassword $pc -KerberosEncryptionType AES128, AES256 -Description $Description
    } else { Set-ADServiceAccount $Name -PrincipalsAllowedToRetrieveManagedPassword $pc }
    foreach ($s in $Spn) { if ((Get-ADServiceAccount $Name -Properties ServicePrincipalNames).ServicePrincipalNames -notcontains $s) { Set-ADServiceAccount $Name -ServicePrincipalNames @{ Add = $s } } }
    "gMSA $($d.NetBIOSName)\$Name`$ dla $Computer; SPN: $((Get-ADServiceAccount $Name -Properties ServicePrincipalNames).ServicePrincipalNames -join ', ')"
    exit 0
} catch { "BŁĄD: $_ (linia $($_.InvocationInfo.ScriptLineNumber))"; exit 1 }
