/* SQL Server 2019 lub nowszy: bazy i konta dla ADMonitoring. Uruchamia administrator SQL w trybie SQLCMD (SSMS: Query > SQLCMD Mode):
     sqlcmd -S SERWER -E -i sqlserver-bazy.sql -v Ingest="FIRMA\gmsa-admoning$" Panel="FIRMA\gmsa-admon$" Owner="FIRMA\gmsa-admonmnt$"
   Encrypt=true wymaga certyfikatu z zaufanego CA na serwerze SQL: sqlserver-certyfikat.ps1.
   Tabele zakłada potem usługa ADMonitoringMaintenance. W appsettings.json:
     "Storage": { "Provider": "sqlserver",
                  "ConnectionString": "Server=SERWER;Database=admonitoring;Integrated Security=true;Encrypt=true",
                  "ArchiveConnectionString": "Server=SERWER;Database=admonitoring_archive;Integrated Security=true;Encrypt=true",
                  "FilesConnectionString": "Server=SERWER;Database=admonitoring_files;Integrated Security=true;Encrypt=true" }
   FilesConnectionString włącza audyt serwerów plików; bez niego baza admonitoring_files zostaje pusta. Skrypt można uruchomić ponownie na istniejącej instalacji. */
:on error exit
USE master;
IF SUSER_ID(N'$(Ingest)') IS NULL CREATE LOGIN [$(Ingest)] FROM WINDOWS;
IF SUSER_ID(N'$(Panel)') IS NULL CREATE LOGIN [$(Panel)] FROM WINDOWS;
IF SUSER_ID(N'$(Owner)') IS NULL CREATE LOGIN [$(Owner)] FROM WINDOWS;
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
IF USER_ID(N'$(Owner)') IS NULL CREATE USER [$(Owner)] FOR LOGIN [$(Owner)];
ALTER ROLE admon_ingest ADD MEMBER [$(Ingest)];
ALTER ROLE admon_panel ADD MEMBER [$(Panel)];
ALTER ROLE db_owner ADD MEMBER [$(Owner)];
GO
USE admonitoring_archive;
IF DATABASE_PRINCIPAL_ID('admon_panel') IS NULL CREATE ROLE admon_panel;
IF USER_ID(N'$(Panel)') IS NULL CREATE USER [$(Panel)] FOR LOGIN [$(Panel)];
IF USER_ID(N'$(Owner)') IS NULL CREATE USER [$(Owner)] FOR LOGIN [$(Owner)];
ALTER ROLE admon_panel ADD MEMBER [$(Panel)];
ALTER ROLE db_owner ADD MEMBER [$(Owner)];
GO
USE admonitoring_files;
IF DATABASE_PRINCIPAL_ID('admon_ingest') IS NULL CREATE ROLE admon_ingest;
IF DATABASE_PRINCIPAL_ID('admon_panel') IS NULL CREATE ROLE admon_panel;
IF USER_ID(N'$(Ingest)') IS NULL CREATE USER [$(Ingest)] FOR LOGIN [$(Ingest)];
IF USER_ID(N'$(Panel)') IS NULL CREATE USER [$(Panel)] FOR LOGIN [$(Panel)];
IF USER_ID(N'$(Owner)') IS NULL CREATE USER [$(Owner)] FOR LOGIN [$(Owner)];
ALTER ROLE admon_ingest ADD MEMBER [$(Ingest)];
ALTER ROLE admon_panel ADD MEMBER [$(Panel)];
ALTER ROLE db_owner ADD MEMBER [$(Owner)];
GO
/* Usuwanie danych i zmiana polityki retencji (ADMonitoring.Server.exe purge) wymaga roli admon_purge w każdej bazie. Rolę zakłada usługa utrzymania
   przy pierwszym starcie. Dodaj do niej osobne konto, którego nie używa żadna usługa: login SQL z hasłem albo konto Windows, np.
     USE master; CREATE LOGIN admon_purge_user WITH PASSWORD = '...', CHECK_POLICY = ON;
     USE admonitoring;         CREATE USER admon_purge_user FOR LOGIN admon_purge_user; ALTER ROLE admon_purge ADD MEMBER admon_purge_user;
     USE admonitoring_archive; CREATE USER admon_purge_user FOR LOGIN admon_purge_user; ALTER ROLE admon_purge ADD MEMBER admon_purge_user;
     USE admonitoring_files;   CREATE USER admon_purge_user FOR LOGIN admon_purge_user; ALTER ROLE admon_purge ADD MEMBER admon_purge_user; */
