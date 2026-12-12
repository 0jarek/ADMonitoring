#!/usr/bin/env bash
# Buduje paczki dla Windows do katalogu publish/: server.zip i agent.zip (z własnym .NET, nic nie trzeba instalować) oraz deploy.zip ze skryptami
set -euo pipefail
cd "$(dirname "$0")/.."
DOTNET=${DOTNET:-$([ -x ~/.dotnet10/dotnet ] && echo ~/.dotnet10/dotnet || echo dotnet)}
if [ -f web/package.json ]; then (cd web && npm ci --silent && npm run build --silent); fi
rm -rf publish; mkdir publish
for p in Server Agent; do
    "$DOTNET" publish "src/ADMonitoring.$p" -c Release -r win-x64 --self-contained -p:PublishReadyToRun=true -o "publish/${p,,}" -v q --nologo
    cp LICENSE "publish/${p,,}/"
    (cd "publish/${p,,}" && rm -f *.pdb && zip -qr "../${p,,}.zip" .)
done
(cd deploy && zip -q ../publish/deploy.zip *.ps1 *.sql)
zip -qj publish/deploy.zip LICENSE
(cd publish && sha256sum *.zip > SHA256SUMS)
ls -lh publish/*.zip
