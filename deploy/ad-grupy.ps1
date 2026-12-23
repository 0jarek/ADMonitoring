<# Uruchomić na kontrolerze domeny, z której logują się użytkownicy panelu. Tworzy dwie grupy dostępu. #>
param([string]$Path = '', [string]$UserGroup = 'ADMonitoring', [string]$AdminGroup = 'ADMonitoring-Admins')
$ErrorActionPreference = 'Stop'
try {
    Import-Module ActiveDirectory
    if (-not $Path) { $Path = (Get-ADDomain).UsersContainer }
    foreach ($g in @(@($UserGroup, 'ADMonitoring: wejście do panelu'), @($AdminGroup, 'ADMonitoring: pełna administracja panelem'))) {
        if (-not (Get-ADGroup -Filter "sAMAccountName -eq '$($g[0])'")) { New-ADGroup -Name $g[0] -SamAccountName $g[0] -GroupScope Global -GroupCategory Security -Path $Path -Description $g[1] }
        "$($g[0]): $((Get-ADGroup $g[0]).SID)"
    }
    exit 0
} catch { "BŁĄD: $_"; exit 1 }
