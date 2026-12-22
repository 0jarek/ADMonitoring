#!/usr/bin/env bash
# Wszystkie testy; bazy w jednorazowych kontenerach. NO_MSSQL=1 pomija SQL Server (potrzebuje ok. 2 GB pamięci).
set -euo pipefail
cd "$(dirname "$0")/.."
DOTNET=${DOTNET:-$([ -x ~/.dotnet10/dotnet ] && echo ~/.dotnet10/dotnet || echo dotnet)}
C=$(docker run -d --rm -e POSTGRES_HOST_AUTH_METHOD=trust -p 127.0.0.1::5432 postgres:18 -c max_connections=500); M=
trap 'docker stop "$C" $M >/dev/null' EXIT
P=$(docker port "$C" 5432 | head -1 | cut -d: -f2)
if [ -z "${NO_MSSQL:-}" ]; then
    SA="T1!$(head -c 18 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    M=$(docker run -d --rm -e ACCEPT_EULA=Y -e MSSQL_PID=Developer -e MSSQL_SA_PASSWORD="$SA" -p 127.0.0.1::1433 mcr.microsoft.com/mssql/server:2022-latest)
    export ADMON_TEST_SQLSERVER="Server=127.0.0.1,$(docker port "$M" 1433 | head -1 | cut -d: -f2);User Id=sa;Password=$SA;TrustServerCertificate=true"
    for _ in $(seq 120); do docker exec -e SQLCMDPASSWORD="$SA" "$M" /opt/mssql-tools18/bin/sqlcmd -C -S localhost -U sa -Q 'SELECT 1' >/dev/null 2>&1 && break; sleep 1; done
fi
for _ in $(seq 60); do docker exec "$C" pg_isready -q -h 127.0.0.1 && break; sleep 0.5; done
ADMON_TEST_POSTGRES="Host=127.0.0.1;Port=$P;Username=postgres" "$DOTNET" test "$@"
