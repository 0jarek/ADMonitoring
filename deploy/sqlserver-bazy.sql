/* SQL Server 2019 lub nowszy: bazy i konta dla ADMonitoring. Uruchamia administrator SQL w trybie SQLCMD (SSMS: Query > SQLCMD Mode):
     sqlcmd -S SERWER -E -i sqlserver-bazy.sql -v Ingest="FIRMA\gmsa-admoning$" Panel="FIRMA\gmsa-admon$" Maintenance="FIRMA\gmsa-admonmnt$" Schema="FIRMA\gmsa-admonsch$" Purge="FIRMA\ADMonitoring-Czyszczenie"
   Encrypt=true wymaga certyfikatu z zaufanego CA na serwerze SQL: sqlserver-certyfikat.ps1.
   Schema to osobne konto z db_owner, używane tylko podczas instalacji i aktualizacji (usługa ADMonitoringSchema, uruchamia ją install-server.ps1).
   Purge to grupa osób, które mogą usuwać dane; działa od razu po zmianie członkostwa i ponownym zalogowaniu.
   Przed aktualizacją do 1.13 uruchom ten skrypt ponownie: odbiera usłudze utrzymania db_owner, a loginom z hasłem prawo do usuwania. W appsettings.json:
     "Storage": { "Provider": "sqlserver",
                  "ConnectionString": "Server=SERWER;Database=admonitoring;Integrated Security=true;Encrypt=true",
                  "ArchiveConnectionString": "Server=SERWER;Database=admonitoring_archive;Integrated Security=true;Encrypt=true",
                  "FilesConnectionString": "Server=SERWER;Database=admonitoring_files;Integrated Security=true;Encrypt=true" }
   FilesConnectionString włącza audyt serwerów plików; bez niego baza admonitoring_files zostaje pusta. Skrypt można uruchomić ponownie na istniejącej instalacji. */
:on error exit
USE master;
IF SUSER_ID(N'$(Ingest)') IS NULL CREATE LOGIN [$(Ingest)] FROM WINDOWS;
IF SUSER_ID(N'$(Panel)') IS NULL CREATE LOGIN [$(Panel)] FROM WINDOWS;
IF SUSER_ID(N'$(Maintenance)') IS NULL CREATE LOGIN [$(Maintenance)] FROM WINDOWS;
IF SUSER_ID(N'$(Schema)') IS NULL CREATE LOGIN [$(Schema)] FROM WINDOWS;
IF SUSER_ID(N'$(Purge)') IS NULL CREATE LOGIN [$(Purge)] FROM WINDOWS;
GO
IF DB_ID('admonitoring') IS NULL CREATE DATABASE admonitoring COLLATE Latin1_General_100_CI_AS_SC;
IF DB_ID('admonitoring_archive') IS NULL CREATE DATABASE admonitoring_archive COLLATE Latin1_General_100_CI_AS_SC;
IF DB_ID('admonitoring_files') IS NULL CREATE DATABASE admonitoring_files COLLATE Latin1_General_100_CI_AS_SC;
GO
-- odczyt w panelu nie blokuje zapisu eventów
ALTER DATABASE admonitoring SET READ_COMMITTED_SNAPSHOT ON WITH ROLLBACK IMMEDIATE;
ALTER DATABASE admonitoring_archive SET READ_COMMITTED_SNAPSHOT ON WITH ROLLBACK IMMEDIATE;
ALTER DATABASE admonitoring_files SET READ_COMMITTED_SNAPSHOT ON WITH ROLLBACK IMMEDIATE;
-- procedura zakładająca partycje działa jako właściciel bazy; konto sa (może być wyłączone) zawsze daje się rozwiązać
ALTER AUTHORIZATION ON DATABASE::admonitoring TO sa;
ALTER AUTHORIZATION ON DATABASE::admonitoring_archive TO sa;
ALTER AUTHORIZATION ON DATABASE::admonitoring_files TO sa;
GO
USE admonitoring;
IF DATABASE_PRINCIPAL_ID('admon_ingest') IS NULL CREATE ROLE admon_ingest;
IF DATABASE_PRINCIPAL_ID('admon_panel') IS NULL CREATE ROLE admon_panel;
IF USER_ID(N'$(Ingest)') IS NULL CREATE USER [$(Ingest)] FOR LOGIN [$(Ingest)];
IF USER_ID(N'$(Panel)') IS NULL CREATE USER [$(Panel)] FOR LOGIN [$(Panel)];
ALTER ROLE admon_ingest ADD MEMBER [$(Ingest)];
ALTER ROLE admon_panel ADD MEMBER [$(Panel)];
IF DATABASE_PRINCIPAL_ID('admon_maintenance') IS NULL CREATE ROLE admon_maintenance;
IF DATABASE_PRINCIPAL_ID('admon_purge') IS NULL CREATE ROLE admon_purge;
IF USER_ID(N'$(Maintenance)') IS NULL CREATE USER [$(Maintenance)] FOR LOGIN [$(Maintenance)];
IF USER_ID(N'$(Schema)') IS NULL CREATE USER [$(Schema)] FOR LOGIN [$(Schema)];
IF USER_ID(N'$(Purge)') IS NULL CREATE USER [$(Purge)] FOR LOGIN [$(Purge)];
IF IS_ROLEMEMBER('db_owner', N'$(Maintenance)') = 1 ALTER ROLE db_owner DROP MEMBER [$(Maintenance)];
ALTER ROLE admon_maintenance ADD MEMBER [$(Maintenance)];
ALTER ROLE db_owner ADD MEMBER [$(Schema)];
ALTER ROLE admon_purge ADD MEMBER [$(Purge)];
DECLARE @s nvarchar(max) = N''; SELECT @s += N'ALTER ROLE admon_purge DROP MEMBER ' + QUOTENAME(u.name) + N';' FROM sys.database_role_members m JOIN sys.database_principals u ON u.principal_id = m.member_principal_id WHERE m.role_principal_id = DATABASE_PRINCIPAL_ID('admon_purge') AND u.type = 'S'; EXEC (@s);
GO
USE admonitoring_archive;
IF DATABASE_PRINCIPAL_ID('admon_panel') IS NULL CREATE ROLE admon_panel;
IF USER_ID(N'$(Panel)') IS NULL CREATE USER [$(Panel)] FOR LOGIN [$(Panel)];
ALTER ROLE admon_panel ADD MEMBER [$(Panel)];
IF DATABASE_PRINCIPAL_ID('admon_maintenance') IS NULL CREATE ROLE admon_maintenance;
IF DATABASE_PRINCIPAL_ID('admon_purge') IS NULL CREATE ROLE admon_purge;
IF USER_ID(N'$(Maintenance)') IS NULL CREATE USER [$(Maintenance)] FOR LOGIN [$(Maintenance)];
IF USER_ID(N'$(Schema)') IS NULL CREATE USER [$(Schema)] FOR LOGIN [$(Schema)];
IF USER_ID(N'$(Purge)') IS NULL CREATE USER [$(Purge)] FOR LOGIN [$(Purge)];
IF IS_ROLEMEMBER('db_owner', N'$(Maintenance)') = 1 ALTER ROLE db_owner DROP MEMBER [$(Maintenance)];
ALTER ROLE admon_maintenance ADD MEMBER [$(Maintenance)];
ALTER ROLE db_owner ADD MEMBER [$(Schema)];
ALTER ROLE admon_purge ADD MEMBER [$(Purge)];
DECLARE @s nvarchar(max) = N''; SELECT @s += N'ALTER ROLE admon_purge DROP MEMBER ' + QUOTENAME(u.name) + N';' FROM sys.database_role_members m JOIN sys.database_principals u ON u.principal_id = m.member_principal_id WHERE m.role_principal_id = DATABASE_PRINCIPAL_ID('admon_purge') AND u.type = 'S'; EXEC (@s);
GO
USE admonitoring_files;
IF DATABASE_PRINCIPAL_ID('admon_ingest') IS NULL CREATE ROLE admon_ingest;
IF DATABASE_PRINCIPAL_ID('admon_panel') IS NULL CREATE ROLE admon_panel;
IF USER_ID(N'$(Ingest)') IS NULL CREATE USER [$(Ingest)] FOR LOGIN [$(Ingest)];
IF USER_ID(N'$(Panel)') IS NULL CREATE USER [$(Panel)] FOR LOGIN [$(Panel)];
ALTER ROLE admon_ingest ADD MEMBER [$(Ingest)];
ALTER ROLE admon_panel ADD MEMBER [$(Panel)];
IF DATABASE_PRINCIPAL_ID('admon_maintenance') IS NULL CREATE ROLE admon_maintenance;
IF DATABASE_PRINCIPAL_ID('admon_purge') IS NULL CREATE ROLE admon_purge;
IF USER_ID(N'$(Maintenance)') IS NULL CREATE USER [$(Maintenance)] FOR LOGIN [$(Maintenance)];
IF USER_ID(N'$(Schema)') IS NULL CREATE USER [$(Schema)] FOR LOGIN [$(Schema)];
IF USER_ID(N'$(Purge)') IS NULL CREATE USER [$(Purge)] FOR LOGIN [$(Purge)];
IF IS_ROLEMEMBER('db_owner', N'$(Maintenance)') = 1 ALTER ROLE db_owner DROP MEMBER [$(Maintenance)];
ALTER ROLE admon_maintenance ADD MEMBER [$(Maintenance)];
ALTER ROLE db_owner ADD MEMBER [$(Schema)];
ALTER ROLE admon_purge ADD MEMBER [$(Purge)];
DECLARE @s nvarchar(max) = N''; SELECT @s += N'ALTER ROLE admon_purge DROP MEMBER ' + QUOTENAME(u.name) + N';' FROM sys.database_role_members m JOIN sys.database_principals u ON u.principal_id = m.member_principal_id WHERE m.role_principal_id = DATABASE_PRINCIPAL_ID('admon_purge') AND u.type = 'S'; EXEC (@s);
GO
