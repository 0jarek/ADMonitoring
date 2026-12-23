<# Podpina do SQL Servera certyfikat z firmowego CA, żeby połączenia z Encrypt=true działały bez TrustServerCertificate.
   Uruchom raz na serwerze SQL, jako administrator, po wydaniu certyfikatu z nazwą tego serwera (magazyn komputera, uwierzytelnianie serwera).
   Uruchamia SQL Server ponownie. Po odnowieniu certyfikatu uruchom jeszcze raz. #>
param([string]$Instance = 'MSSQLSERVER')
. "$PSScriptRoot\common.ps1"
try {
    $fqdn = [Net.Dns]::GetHostEntry('').HostName
    $name = if ($Instance -eq 'MSSQLSERVER') { 'MSSQLSERVER' } else { "MSSQL`$$Instance" }
    $svc = Get-CimInstance Win32_Service -Filter "Name='$name'"; if (-not $svc) { throw "nie ma usługi $name; podaj nazwę instancji w -Instance" }
    $id = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL').$Instance
    Grant-CertKey $fqdn $svc.StartName
    $c = Find-ServerCert $fqdn
    Set-ItemProperty "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\$id\MSSQLServer\SuperSocketNetLib" Certificate $c.Thumbprint.ToLowerInvariant()
    $dep = @(Get-Service $name -DependentServices | Where-Object Status -eq Running)
    Restart-Service $name -Force; $dep | Start-Service
    "$name`: $((Get-Service $name).Status), certyfikat $($c.Subject), ważny do $($c.NotAfter.ToString('yyyy-MM-dd'))"
    exit 0
} catch { "BŁĄD: $_ (linia $($_.InvocationInfo.ScriptLineNumber))"; exit 1 }
