# ADMonitoring

Audyt Active Directory na podstawie eventów zebranych przez Windows Event Collector (WEC). Agent na serwerze WEC rozkłada eventy na pola i przekazuje je do bazy. Panel WWW pokazuje, kto, co, kiedy i skąd zmienił, łączy zdarzenia ze sobą, śledzi konta po SID i zgłasza alerty. Opcjonalnie pokazuje też operacje na plikach na serwerach Windows, bez instalowania na nich czegokolwiek.

**Stan: wersja alfa 1.12 (POC)**, przetestowana w środowisku testowym: 5 domen w 3 lasach bez relacji zaufania, Server 2022 i 2025. Panel po polsku i angielsku. Nie jest gotowa do produkcji, zob. [znane ograniczenia](docs/projekt.md#znane-ograniczenia).

Jak to działa, na diagramach: [docs/architektura.md](docs/architektura.md).

## Wdrożenie
Wszystko w jednym dokumencie, [docs/instalacja.md](docs/instalacja.md):

| | |
|---|---|
| [Wymagania](docs/instalacja.md#2-wymagania) | serwery, baza, CA, audyt na kontrolerach, DNS |
| [Ruch sieciowy](docs/instalacja.md#3-ruch-sieciowy) | każde połączenie: skąd, dokąd, port, po co i czy wymagane; LDAPS, StartTLS czy LDAP z podpisem |
| [Konta i uprawnienia](docs/instalacja.md#4-konta-i-uprawnienia) | konto po koncie: jakie prawa i po co, z poleceniami PowerShell do ich nadania; certyfikaty; grupy i role; kto jest potrzebny do instalacji |
| [Kroki instalacji](docs/instalacja.md#5-kroki-instalacji) | od kont w AD do SSO w przeglądarkach, potem sprawdzenie, aktualizacja i diagnostyka |

W skrócie: dwa serwery (WEC z agentem i serwer aplikacji z bazą), jedno Enterprise CA, porty 5986, 8443 i 443, pięć kont gMSA. Opcjonalnie synchronizacja katalogu: LDAPS 636 albo LDAP 389 do każdej domeny, na koncie tylko do odczytu. Żadnych haseł w konfiguracji i żadnych relacji zaufania między domenami.

## Dokumentacja
| | |
|---|---|
| [Jak to działa](docs/architektura.md) | diagramy: przepływ eventów, połączenia i konta, prawa w bazie, logowanie, usuwanie danych |
| [Instrukcja panelu](docs/instrukcja.md) | co gdzie jest, ustawienia języka i daty, obsługa alertów, powiadomienia, raporty okresowe i dla audytora, treść zmian GPO, certyfikaty i słabe szablony, operacje na plikach, własne alerty (zmiana grupy, konta, OU, logowanie, z wybranego zdarzenia), kopiowanie eventów z anonimizacją, śledztwo, role, retencja |
| [Wdrożenie](docs/instalacja.md) | wymagania, ruch sieciowy, konta i uprawnienia, instalacja krok po kroku, diagnostyka |
| [Bezpieczeństwo](docs/bezpieczenstwo.md) | zasady kont, łącza, niezmienność, usuwanie danych, przed czym to **nie** chroni |
| [Projekt](docs/projekt.md) | budowa, decyzje, ograniczenia, dalsze kroki |
| [Nowy silnik bazy](docs/nowy-silnik-bazy.md) | jak dodać kolejny obok PostgreSQL i SQL Servera |
| [Odczyt z WEC na Server 2025](docs/odczyt-wec.md) | dlaczego czytamy bez filtra |

## Kod
| Katalog | |
|---|---|
| `src/ADMonitoring.Core` | model eventu, parser XML, katalog obsługiwanych eventów, kontrakty bazy |
| `src/ADMonitoring.Agent` | usługa na WEC: odczyt, kolejka, wysyłka, synchronizacja katalogu AD |
| `src/ADMonitoring.Storage` | PostgreSQL i SQL Server |
| `src/ADMonitoring.Server` | jeden program, trzy usługi: `ingest`, `panel`, `maintenance`, i polecenia `schema` (instalator) i `purge` |
| `web` | panel (React, TypeScript) |
| `deploy` | skrypty instalacyjne |
| `tests` | testy |

```bash
tests/run.sh          # wszystkie testy, bazy w kontenerach Dockera (NO_MSSQL=1 pomija SQL Server)
deploy/publish.sh     # publish/agent.zip i publish/server.zip
cd web && npm run dev # panel w trybie deweloperskim
```
Potrzebne: .NET SDK 10, Node.js, Docker. Serwery docelowe nie wymagają instalowania .NET.

## Licencja
[MIT z warunkiem Commons Clause](LICENSE). W skrócie (wiąże treść pliku `LICENSE`):

- **wolno** używać za darmo, także w firmie, zmieniać kod i przekazywać go dalej z zachowaniem licencji,
- **nie wolno** sprzedawać programu ani jego zmienionych wersji, w tym pobierać opłat za hosting, konsultacje lub wsparcie, których wartość wynika w całości lub w istotnej części z tego programu.

To licencja z dostępnym kodem (source-available), nie open source w rozumieniu OSI. Dołączone biblioteki i .NET mają własne licencje.
