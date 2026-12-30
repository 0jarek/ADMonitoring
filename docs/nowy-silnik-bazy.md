# Nowy silnik bazy

Wzorem są `Storage/Postgres` i `Storage/SqlServer`. Potrzebne są cztery rzeczy:

1. **Schemat** `Schema/001.sql` i `archive-001.sql`: te same tabele i kolumny. Klucz główny `events` to `(time, computer, channel, record_id)`, partycje miesięczne w UTC. Baza sama ma:
   - dać odbiorowi tylko dopisywanie, a panelowi tylko odczyt eventów,
   - odrzucać UPDATE i DELETE na `events`, `panel_audit`, `install_settings` i `maintenance_log`, także dla właściciela,
   - mieć procedury `admon_ensure_partition`, `admon_purge_months`, `admon_purge_month`, `admon_set_policy`, `admon_purge_note`, `admon_archive_begin` i `admon_archive_finish`,
   - prowadzić `maintenance_log` samodzielnie (`admon_log`): numer, czas, konto z logowania i skrót zgodny z `LogChain.Hash`,
   - uzupełniać `event_hourly` wyzwalaczem po każdym dopisaniu do `events` i usuwać z niej miesiąc razem z eventami.
2. **`IIngestStore`**: zapis paczki w jednej transakcji. Duble pomija klucz, bo konto nie ma prawa czytać eventów.
3. **`IMaintenanceStore`**: migracje, partycje, archiwizacja ze sprawdzeniem zawartości, dziennik ze skrótami.
4. **`ISqlDialect`**: kilka różnic składni. Zapytania panelu (`SqlPanelStore`) są wspólne.

Potem wpis w `Server/Common/Storage.cs` i klasa testów dziedzicząca po `StoreContract`. Testy otwierają trzy osobne połączenia, po jednym na konto usługi, i sprawdzają także, czego danemu kontu **nie wolno**. Silnik jest gotowy, gdy przechodzą wszystkie.

**Zmiana schematu:** nowy plik `002.sql` dla każdego silnika i większy numer w `SchemaVersion`. Plików już wydanych nie zmieniamy.
