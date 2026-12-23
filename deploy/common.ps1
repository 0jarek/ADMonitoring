# Wspólne funkcje instalatorów (PowerShell 5.1)
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices; using System.Security.Principal;
public static class Lsa {
  [StructLayout(LayoutKind.Sequential)] struct US { public ushort Length, Max; public IntPtr Buffer; }
  [StructLayout(LayoutKind.Sequential)] struct OA { public int Length; public IntPtr Root, Name; public int Attr; public IntPtr Sd, Qos; }
  [DllImport("advapi32.dll")] static extern uint LsaOpenPolicy(IntPtr sys, ref OA oa, int access, out IntPtr h);
  [DllImport("advapi32.dll")] static extern uint LsaAddAccountRights(IntPtr h, byte[] sid, US[] r, int n);
  [DllImport("advapi32.dll")] static extern int LsaNtStatusToWinError(uint s);
  [DllImport("advapi32.dll")] static extern uint LsaClose(IntPtr h);
  public static void Grant(string sid, string right) {
    var s = new SecurityIdentifier(sid); var b = new byte[s.BinaryLength]; s.GetBinaryForm(b, 0);
    var oa = new OA(); oa.Length = Marshal.SizeOf(typeof(OA)); IntPtr h;
    uint st = LsaOpenPolicy(IntPtr.Zero, ref oa, 0x810, out h); if (st != 0) throw new System.ComponentModel.Win32Exception(LsaNtStatusToWinError(st));
    var u = new US { Buffer = Marshal.StringToHGlobalUni(right), Length = (ushort)(right.Length * 2), Max = (ushort)(right.Length * 2 + 2) };
    st = LsaAddAccountRights(h, b, new[] { u }, 1); LsaClose(h); Marshal.FreeHGlobal(u.Buffer);
    if (st != 0) throw new System.ComponentModel.Win32Exception(LsaNtStatusToWinError(st));
  }
}
'@
function Sid([string]$Account) { (New-Object Security.Principal.NTAccount $Account).Translate([Security.Principal.SecurityIdentifier]).Value }

# Usługa na gMSA: prawo logowania jako usługa, konto zarządzane, automatyczny start i wznawianie po awarii
function Set-GmsaService([string]$Name, [string]$Display, [string]$Command, [string]$Account, [string]$DependsOn = '') {
    [Lsa]::Grant((Sid $Account), 'SeServiceLogonRight')
    if (-not (Get-Service $Name -ErrorAction SilentlyContinue)) { New-Service -Name $Name -DisplayName $Display -BinaryPathName $Command -StartupType Automatic | Out-Null }
    $svc = Get-CimInstance Win32_Service -Filter "Name='$Name'"
    $r = Invoke-CimMethod $svc -MethodName Change -Arguments @{ StartName = $Account; StartPassword = ''; PathName = $Command; DisplayName = $Display }
    if ($r.ReturnValue -ne 0) { throw "zmiana konta usługi ${Name}: kod $($r.ReturnValue)" }
    sc.exe managedaccount $Name true | Out-Null
    if ($DependsOn) { sc.exe config $Name depend= $DependsOn | Out-Null }
    sc.exe config $Name start= delayed-auto | Out-Null
    sc.exe failure $Name reset= 86400 actions= restart/10000/restart/30000/restart/60000 | Out-Null
}

# Prawo odczytu klucza prywatnego certyfikatu komputera
function Find-ServerCert([string]$DnsName) {
    $c = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date) -and $_.DnsNameList.Unicode -contains $DnsName } | Sort-Object NotAfter | Select-Object -Last 1
    if (-not $c) { throw "brak certyfikatu dla $DnsName w LocalMachine\My" }
    $c
}
function Grant-CertKey([string]$DnsName, [string]$Account) {
    $c = Find-ServerCert $DnsName
    $k = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($c)
    $f = if ($k.Key) { $k.Key.UniqueName } else { $k.CspKeyContainerInfo.UniqueKeyContainerName }
    $p = "$env:ProgramData\Microsoft\Crypto\Keys\$f", "$env:ProgramData\Microsoft\Crypto\RSA\MachineKeys\$f" | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $p) { throw "brak pliku klucza $f" }
    icacls $p /grant "*$(Sid $Account):R" | Out-Null
    "klucz certyfikatu $($c.Thumbprint): odczyt dla $Account"
}

# Katalog tylko dla Administrators i SYSTEM, plus wskazane konto z podanym prawem
function Set-PrivateDir([string]$Path, [string]$Account, [string]$Right) {
    New-Item -ItemType Directory -Force $Path | Out-Null
    icacls $Path /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' "*$(Sid $Account):(OI)(CI)$Right" | Out-Null
}

function Expand-App([string]$Zip, [string]$Dir, [string[]]$Service) {
    foreach ($s in $Service) { if (Get-Service $s -ErrorAction SilentlyContinue) { Stop-Service $s -Force -ErrorAction SilentlyContinue } }
    # zatrzymanie usługi nie czeka na koniec procesu (np. tuż po starcie systemu); pliki są wolne dopiero, gdy proces zniknie
    $full = [IO.Path]::GetFullPath($Dir).TrimEnd('\') + '\'
    for ($i = 0; $i -lt 60; $i++) {
        $p = @(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($full, [StringComparison]::OrdinalIgnoreCase) })
        if (-not $p) { break }
        if ($i -eq 30) { $p | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue } }
        Start-Sleep 1
    }
    if (Test-Path $Dir) { Get-ChildItem $Dir | Where-Object Name -ne 'appsettings.Production.json' | Remove-Item -Recurse -Force }
    New-Item -ItemType Directory -Force $Dir | Out-Null
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $z = [IO.Compression.ZipFile]::OpenRead($Zip)
    try { foreach ($e in $z.Entries) { if ($e.Name) { $t = Join-Path $Dir $e.FullName; New-Item -ItemType Directory -Force (Split-Path $t) | Out-Null; [IO.Compression.ZipFileExtensions]::ExtractToFile($e, $t, $true) } } } finally { $z.Dispose() }
}

function Add-EventSource([string]$Name) { if (-not [Diagnostics.EventLog]::SourceExists($Name)) { New-EventLog -LogName Application -Source $Name } }
function Show-Events([string]$Name) { Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = $Name; StartTime = (Get-Date).AddMinutes(-2) } -MaxEvents 5 -ErrorAction SilentlyContinue | ForEach-Object { "  $($_.LevelDisplayName): $($_.Message)" } }

# Wykonuje SQL na superużytkowniku PostgreSQL, który normalnie nie ma żadnego wpisu w pg_hba.conf. Baza i zależne usługi stoją około minuty.
# Na ten czas baza startuje na 127.0.0.1:55432 i wpuszcza tylko osobę, która uruchomiła skrypt. $After: zmiany w plikach, gdy SQL się udał. Zwraca opis stanu albo zgłasza błąd.
function Invoke-DbSuperuser([string]$Sql, [string]$Dir, [string]$Data, [scriptblock]$After) {
    $bin = "$Dir\pgsql\bin"; $tmp = "$Data\superuser-tmp"; $started = $false; $err = $null
    $id = [Security.Principal.WindowsIdentity]::GetCurrent(); $me = "*$($id.User.Value)"
    $deps = @(Get-Service ADMonitoringDB -DependentServices | Where-Object Status -eq 'Running')
    try {
        Stop-Service ADMonitoringDB -Force
        icacls $Data /grant "${me}:(OI)(CI)F" /T /C /Q | Out-Null; icacls $Dir /grant "${me}:(OI)(CI)RX" /T /C /Q | Out-Null
        New-Item -ItemType Directory -Force $tmp | Out-Null; $enc = New-Object Text.UTF8Encoding $false; $u = $id.Name -split '\\'
        $realm = (Get-CimInstance Win32_ComputerSystem).Domain
        [IO.File]::WriteAllText("$tmp\hba.conf", "host postgres postgres 127.0.0.1/32 sspi map=me include_realm=1`n", $enc)
        [IO.File]::WriteAllText("$tmp\ident.conf", (@($u[0], $realm, $realm.ToUpper(), $env:USERDNSDOMAIN) | Where-Object { $_ } | Select-Object -Unique | ForEach-Object { "me `"$($u[1])@$_`" postgres`n" }) -join '', $enc)
        $f = $tmp -replace '\\', '/'
        Start-Process "$bin\pg_ctl.exe" -ArgumentList "start -w -D `"$Data`" -l `"$tmp\start.log`" -o `"-p 55432 -c listen_addresses=127.0.0.1 -c logging_collector=off -c hba_file=$f/hba.conf -c ident_file=$f/ident.conf`"" -WindowStyle Hidden
        $started = $true
        for ($i = 0; $i -lt 60; $i++) { & "$bin\pg_isready.exe" -q -h 127.0.0.1 -p 55432; if ($LASTEXITCODE -eq 0) { break }; Start-Sleep 1 }
        # SQL idzie wejściem standardowym, nie w wierszu poleceń: bywa w nim hasło
        $OutputEncoding = [Text.Encoding]::ASCII; $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        $out = $Sql | & "$bin\psql.exe" -X -q -h 127.0.0.1 -p 55432 -U postgres -d postgres -v ON_ERROR_STOP=1 2>&1 | Out-String; $rc = $LASTEXITCODE; $ErrorActionPreference = $old
        if ($rc) { throw "psql kod ${rc}: $out" }
        if ($After) { & $After | Out-Null }
    } catch { $err = $_ }
    finally {
        $ErrorActionPreference = 'Continue'
        if ($started) { & "$bin\pg_ctl.exe" stop -w -m fast -D $Data 2>&1 | Out-Null }
        # pg_ctl zwalnia plik dziennika chwilę po zatrzymaniu bazy
        for ($i = 0; $i -lt 20 -and (Test-Path $tmp); $i++) { Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue; if (Test-Path $tmp) { Start-Sleep -Milliseconds 500 } }
        icacls $Data /remove:g $me /T /C /Q | Out-Null; icacls $Dir /remove:g $me /T /C /Q | Out-Null
        Start-Service ADMonitoringDB; Start-Sleep 3; $deps | ForEach-Object { Start-Service $_.Name }
    }
    $state = "usługi: $((@('ADMonitoringDB') + $deps.Name | Select-Object -Unique | ForEach-Object { "$_ $((Get-Service $_).Status)" }) -join ', ')"
    if ($err) { throw "$err; $state" }
    $state
}
