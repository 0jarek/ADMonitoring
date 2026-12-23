# Projekt

## Przepływ
1. Kontrolery i serwery przesyłają eventy przez WEF do dziennika Forwarded Events na serwerze WEC.
2. **Agent** czyta dziennik na bieżąco i bez filtra (na Server 2025 filtrowanie gubi eventy, zob. [odczyt-wec.md](odczyt-wec.md)). Wybiera eventy audytowe, rozkłada je na pola i odkłada paczkami na dysk. Gdy dziennik został w międzyczasie zarchiwizowany, doczytuje z plików archiwum.
3. Wysyła paczki do usługi **odbioru**. Paczkę kasuje dopiero po potwierdzeniu zapisu w bazie, więc niedostępność serwera aplikacji niczego nie gubi.
4. Odbiór zapisuje paczkę w jednej transakcji. Brakujące SID-y wykonawców uzupełnia z katalogu AD.
5. **Panel** czyta bazę i co chwilę sprawdza reguły alertów.
6. **Utrzymanie** zakłada schemat i partycje, archiwizuje. Dane usuwa tylko ręczne polecenie `purge`.

Agent raz na godzinę synchronizuje też z kontrolerów listę kont, grup, członkostw i GPO.

## Brak dubli
Tożsamość eventu to czas + komputer + dziennik + oryginalny numer rekordu i jest kluczem głównym. Sam numer nie wystarcza, bo po wyczyszczeniu dziennika liczy się od nowa. Powtórna wysyłka tej samej paczki, także równoległa, niczego nie dopisuje.

## Decyzje
| Decyzja | Dlaczego |
|---|---|
| Bez bazy na WEC | kolejka plików wystarcza, a na WEC nie ma czego utrzymywać ani chronić |
| Usługa odbioru zamiast bazy wystawionej do WEC | agent nie ma dostępu do bazy, a między domenami nie ma zaufania |
| Trzy usługi na trzech kontach | przejęcie panelu nie daje prawa do zmiany danych |
| Retencja całymi miesiącami | usunięcie partycji jest szybkie, a pojedynczych eventów nikt nie może kasować |
| XML obok pól | oryginał jest dowodem, a nowe pola da się z niego wyliczyć później |
| Dwie grupy w AD, reszta w aplikacji | role dla domen bez mnożenia grup |
| PostgreSQL jako pierwszy silnik | bez licencji, partycje, kopiowanie binarne; SQL Server przechodzi te same testy |

## Co sprawdzono
Na żywo w środowisku testowym, 2026-12-11 (PostgreSQL 18, serwer WEC i serwer aplikacji na Server 2025):

| Test | Wynik |
|---|---|
| Działania symulatora AD a baza, 5 domen | 1054 z 1054 mają w bazie osobny event w ciągu 2 minut |
| Baza po testach | 88 992 eventy, dubli 0, brakujących 0, odrzuconych 0 |
| Serwer aplikacji wyłączony na 15 minut, w tym czasie restart agenta | eventy czekały w kolejce na dysku, po powrocie zapisane w kilka sekund, bez strat i dubli |
| Restart całego serwera WEC | agent wznowił pracę, kolejka pusta, brakujących 0 |
| SSO z Windows i z Edge | Kerberos wpuszcza, konto bez grupy dostaje 403, NTLM odrzucony |
| Usuwanie danych | w wersji 1.5 wnioski w panelu; od 1.6 polecenie `purge` na serwerze z hasłem do bazy, sprawdzone na PostgreSQL w labie |
| Rola tylko dla jednej domeny | operator z rolą w jednej domenie obsłuży alert i wyeksportuje CSV, w innej domenie dostaje 403 |

Testy automatyczne: 82, w tym ten sam zestaw dla PostgreSQL 18 i SQL Server 2022.

Niesprawdzone na żywo: archiwizacja i usuwanie na danych testowych (są za młode; sprawdzają to testy), archiwizacja dziennika WEC dokładnie w chwili odczytu, kasowanie archiwów WEC po 30 dniach, dłuższa awaria serwera WEC.

## Znane ograniczenia
- **Treść GPO:** wymaga skryptu na kontrolerach. Ustawienia rejestru mają nazwy kluczy, bez opisów z szablonów ADMX; ustawień, których panel nie rozkłada (np. IPsec, sieci bezprzewodowe), nie widać. Dwie zmiany w ciągu kilku minut łączą się w jedną.
- **Pliki i udziały** nie są obsługiwane.
- **Raporty:** pokazują AD, a nie systemy finansowe, bazy ani aplikacje. Zasady haseł to domyślna polityka domeny, bez osobnych polityk (PSO). Odnośniki do ISO 27001 i COBIT nie były sprawdzone z płatnym tekstem norm. Raportów na razie nie usuwa żadne narzędzie, także po okresie przechowywania.
- **Powiadomienia:** e-mail i syslog sprawdzono w labie na lokalnych odbiornikach, webhook w testach; nie sprawdzono na prawdziwym Teams, Slacku ani z STARTTLS, logowaniem do SMTP i syslogiem po TLS.
- **Wydajność:** zestawienia liczą się przy każdym wejściu na surowych danych. W środowisku testowym jest ich kilkadziesiąt tysięcy; przy dziesiątkach milionów potrzebne będą tabele podsumowań. Tego nie testowano.
- **Wykresy** powyżej 31 dni dzielą doby według UTC, nie czasu lokalnego. Nie obejmują archiwum.
- **Archiwizacja** na czas kopiowania miesiąca wstrzymuje zapis nowych eventów (na SQL Serverze wszystkich, na PostgreSQL tylko z tego miesiąca). Agent trzyma je wtedy u siebie.
- **Jeden serwer:** brak wysokiej dostępności i automatycznych kopii zapasowych. Kopię bazy trzeba ustawić osobno.
- **SQL Server:** nie wykonano instalacji na Windows z kontami gMSA.
- **Konfiguracja agenta i serwera** jest w pliku `appsettings.Production.json` obok programu (instalatory przyjmują go parametrem `-Settings` i zostawiają przy aktualizacji). Zmiana wymaga restartu usługi.
- **Reguły własne z progiem** liczą eventy od uruchomienia usługi panelu; seria rozciągnięta na restart może nie dać alertu. Reguły nie łączą różnych zdarzeń w kolejności i nie sprawdzają braku zdarzeń.

## Dalsze kroki
1. Tabele podsumowań i test na dużym wolumenie.
2. Kopia zapasowa jako część instalacji.
3. Podpisane pliki programu.
