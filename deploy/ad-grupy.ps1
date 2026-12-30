<# Uruchomić na kontrolerze domeny, z której logują się użytkownicy panelu. Tworzy dwie grupy dostępu i pustą grupę osób, które mogą usuwać dane (polecenie purge). #>
param([string]$Path = '', [string]$UserGroup = 'ADMonitoring', [string]$AdminGroup = 'ADMonitoring-Admins', [string]$PurgeGroup = 'ADMonitoring-Czyszczenie')
$ErrorActionPreference = 'Stop'
try {
    Import-Module ActiveDirectory
    if (-not $Path) { $Path = (Get-ADDomain).UsersContainer }
    foreach ($g in @(@($UserGroup, 'ADMonitoring: wejście do panelu'), @($AdminGroup, 'ADMonitoring: pełna administracja panelem'), @($PurgeGroup, 'ADMonitoring: usuwanie danych po okresie przechowywania'))) {
        if (-not (Get-ADGroup -Filter "sAMAccountName -eq '$($g[0])'")) { New-ADGroup -Name $g[0] -SamAccountName $g[0] -GroupScope Global -GroupCategory Security -Path $Path -Description $g[1] }
        "$($g[0]): $((Get-ADGroup $g[0]).SID)"
    }
    exit 0
} catch { "BŁĄD: $_"; exit 1 }
