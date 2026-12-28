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
| Liczby godzinowe obok eventów | wykresy nie czytają całej tabeli; uzupełnia je wyzwalacz w bazie w tej samej transakcji, więc zawsze zgadzają się z eventami |
| XML obok pól | oryginał jest dowodem, a nowe pola da się z niego wyliczyć później |
| Dwie grupy w AD, reszta w aplikacji | role dla domen bez mnożenia grup |
| Pliki osobno: dziennik na WEC, usługa, kolejka i baza | plików jest dużo więcej niż zmian w AD; ich zalew ani awaria nie zatrzymują zbierania z kontrolerów. Usługa plików ma niższy priorytet, a serwer przyjmuje jej paczki po jednej |
| Bez agenta na serwerach plików | wystarczają audyt Windows i WEF; zbędne zdarzenia odsiewa zapytanie subskrypcji już na serwerze plików |
| W bazie plików operacje, nie eventy | Windows zapisuje użycie praw: jedno usunięcie to dwa eventy, a zapis dokumentu kilkanaście. Usługa składa je w jedną operację. Oryginalny XML zostaje tylko w dzienniku na WEC i jego archiwach (domyślnie 7 dni) |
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
| Ataki w labie (1.9): zgadywanie haseł na 15 kontach, Kerberoasting (8 usług, bilety RC4) | oba wykryte i zgłoszone alertem; przy zgadywaniu haseł wszystkie 44 nieudane próby z kontrolera są w bazie |
| SQL Server 2022 na Windows zamiast PostgreSQL (1.9) | instalacja, panel, raporty i `purge` działają; te same eventy co w PostgreSQL |
| 3000 plików utworzonych i usuniętych w 16 s przy zatrzymanej usłudze plików (1.11) | zdarzenia AD przychodziły dalej; po starcie usługi w bazie po 25 s było dokładnie 3000 utworzeń i 3000 usunięć |
| Odczyt pliku z folderu pod nadzorem (1.11) | alert dla osoby spoza grupy; usunięcie pliku przez członka grupy alertu nie tworzy |
| Rola tylko dla jednej domeny | operator z rolą w jednej domenie obsłuży alert i wyeksportuje CSV, w innej domenie dostaje 403 |

Testy automatyczne: 272, w tym ten sam zestaw dla PostgreSQL 18 i SQL Server 2022.

Niesprawdzone na żywo: archiwizacja i usuwanie na danych testowych (są za młode; sprawdzają to testy), archiwizacja dziennika WEC dokładnie w chwili odczytu, kasowanie archiwów WEC po 30 dniach, dłuższa awaria serwera WEC.

## Znane ograniczenia
- **Treść GPO:** wymaga skryptu na kontrolerach. Ustawienia rejestru mają nazwy kluczy, bez opisów z szablonów ADMX; ustawień, których panel nie rozkłada (np. IPsec, sieci bezprzewodowe), nie widać. Dwie zmiany w ciągu kilku minut łączą się w jedną.
- **Certyfikaty:** ocena obejmuje to, co jest w AD. Ustawień samego CA (ESC6, ESC7, ESC8, ESC11) nie widać, a zmiana wprost w rejestrze serwera CA (także `certutil -setreg`) nie tworzy zdarzenia CA. Eksport klucza urzędu też go nie tworzy, więc certyfikatów podrobionych skradzionym kluczem panel nie wykryje. Grup w uprawnieniach szablonu nie rozwijamy: grupa, w której przez zagnieżdżenie jest każdy, liczy się jako wymieniona grupa. Zgodność certyfikatu z wnioskodawcą sprawdzamy tylko dla domen z synchronizacją katalogu.
- **Pliki i udziały:** tylko serwery Windows. Windows nie zapisuje nowej nazwy pliku po zmianie nazwy; widać starą nazwę, folder docelowy i kto to zrobił. Pustego folderu nie widać przy tworzeniu, chyba że włączono `-Read` albo `-NewFolders`. Gdy Windows nie zapisał, czym się skończyło otwarcie z prawem usunięcia, wpis ma uwagę. Skopiowania pliku na zewnątrz nie da się odróżnić od odczytu. Nie wiadomo, co zmieniono w treści. Raporty okresowe nie obejmują plików. Serwer z domeny, z której nie przychodzą żadne inne dane, nie jest widoczny w panelu. Zmierzono serię 6000 operacji z jednego serwera; stałego dużego ruchu z wielu serwerów nie mierzono. Zapisu z prawdziwego Worda i Excela nie sprawdzono, tylko ten sam sposób zapisu odtworzony skryptem.
- **Raporty:** pokazują AD, a nie systemy finansowe, bazy ani aplikacje. Zasady haseł to domyślna polityka domeny, bez osobnych polityk (PSO). Odnośniki do ISO 27001 i COBIT nie były sprawdzone z płatnym tekstem norm. Raportów na razie nie usuwa żadne narzędzie, także po okresie przechowywania.
- **Powiadomienia:** e-mail i syslog sprawdzono w labie na lokalnych odbiornikach, webhook w testach; nie sprawdzono na prawdziwym Teams, Slacku ani z STARTTLS, logowaniem do SMTP i syslogiem po TLS.
- **Wydajność:** zmierzona na PostgreSQL, 6 mln eventów z 30 dni (ok. 200 tys. dziennie). Wykresy i liczniki do 40 ms, listy zdarzeń do 20 ms, rankingi (np. kto najczęściej) za 7 dni do 1,6 s, za 30 dni do 2,2 s, raport ogólny za 30 dni 5 s. Większych baz ani SQL Servera przy takiej liczbie nie mierzono. Filtr po nazwie, adresie czy komputerze liczy wykres z samych eventów, więc przy długim okresie trwa dłużej.
- **Wykresy** powyżej 31 dni dzielą doby według UTC, nie czasu lokalnego. Nie obejmują archiwum.
- **Archiwizacja** na czas kopiowania miesiąca wstrzymuje zapis nowych eventów (na SQL Serverze wszystkich, na PostgreSQL tylko z tego miesiąca). Agent trzyma je wtedy u siebie.
- **Jeden serwer:** brak wysokiej dostępności i automatycznych kopii zapasowych. Kopię bazy trzeba ustawić osobno.
- **SQL Server:** instalację na Windows z gMSA sprawdzono w labie na wersji Express, z bazą na tym samym serwerze. Baza na osobnym serwerze i instancja nazwana nie były sprawdzone.
- **Konfiguracja agenta i serwera** jest w pliku `appsettings.Production.json` obok programu (instalatory przyjmują go parametrem `-Settings` i zostawiają przy aktualizacji). Zmiana wymaga restartu usługi.
- **Operator przy `purge`:** `--operator` zapisuje to, co podano. Program nie sprawdza, kto uruchomił zadanie, więc powiązanie z osobą trzeba potwierdzić w systemie zgłoszeń albo dzienniku narzędzia, które je uruchomiło.
- **Konto utrzymania** jest właścicielem baz (na SQL Serverze `db_owner`), więc kto je przejmie, może obejść zabezpieczenia dzienników. Rozdzielenie go od konta aktualizacji schematu jest planowane.
- **Reguły własne z progiem** liczą eventy od uruchomienia usługi panelu; seria rozciągnięta na restart może nie dać alertu. Reguły nie łączą różnych zdarzeń w kolejności i nie sprawdzają braku zdarzeń.

## Dalsze kroki
1. Kopia zapasowa jako część instalacji.
2. Podpisane pliki programu.
