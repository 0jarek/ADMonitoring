<# Serwery plików, krok 2: które foldery obejmuje audyt (SACL na folderze, dziedziczony w dół). Nie zmienia uprawnień użytkowników.
   Uruchom jako administrator serwera plików: na nim samym albo zdalnie, np. -Path '\\FS01\D$\Dane'. Na serwerze nic nie zostaje poza wpisem audytu na folderze.
     .\pliki-sacl.ps1 -Path 'D:\Dane'                    utworzenie, zmiana, usunięcie, uprawnienia i odmowy tych działań
     .\pliki-sacl.ps1 -Path 'D:\Dane\Kadry' -Read        dodatkowo każdy odczyt i odmowa odczytu; używaj na wybranych folderach
     .\pliki-sacl.ps1 -Path 'D:\Dane' -NewFolders        dodatkowo tworzenie pustych folderów (każde wejście do folderu zapisuje wtedy zdarzenie w lokalnym dzienniku)
     .\pliki-sacl.ps1 -Path 'D:\Dane' -Show | -Remove    pokazuje albo zdejmuje
   Na dużym drzewie Windows przepisuje dziedziczone wpisy na każdym pliku, więc pierwsze uruchomienie może trwać długo. Zrób to poza godzinami pracy. #>
param([Parameter(Mandatory)][string[]]$Path, [switch]$Read, [switch]$NewFolders, [switch]$Show, [switch]$Remove)
$ErrorActionPreference = 'Stop'
$all = [Security.Principal.SecurityIdentifier]'S-1-1-0'; $rights = 'WriteData, AppendData, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
try {
    foreach ($p in $Path) {
        $d = Get-Item -LiteralPath $p -Force; if (-not $d.PSIsContainer) { throw "$p nie jest folderem" }
        $a = New-Object Security.AccessControl.DirectorySecurity $d.FullName, 'Audit'
        if (-not $Show) {
            foreach ($r in @($a.GetAuditRules($true, $false, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference -eq $all })) { [void]$a.RemoveAuditRuleSpecific($r) }
            if (-not $Remove) {
                $x = $rights; if ($Read) { $x += ', ReadData' }
                $a.AddAuditRule((New-Object Security.AccessControl.FileSystemAuditRule $all, $x, 'ContainerInherit, ObjectInherit', 'None', 'Success, Failure'))
                if ($NewFolders -and -not $Read) { $a.AddAuditRule((New-Object Security.AccessControl.FileSystemAuditRule $all, 'ReadData', 'ContainerInherit', 'None', 'Success')) }
            }
            $d.SetAccessControl($a); $a = New-Object Security.AccessControl.DirectorySecurity $d.FullName, 'Audit'
        }
        "== $p"; $rules = @($a.GetAuditRules($true, $true, [Security.Principal.SecurityIdentifier])); if (-not $rules) { '  bez audytu' }
        $rules | ForEach-Object { "  $($_.IdentityReference) $($_.AuditFlags): $($_.FileSystemRights)$(if ($_.IsInherited) { ' (odziedziczone)' })" }
    }
    exit 0
} catch { "BŁĄD: $_ (linia $($_.InvocationInfo.ScriptLineNumber))"; exit 1 }
