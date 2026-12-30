# Bezpieczeństwo

## Konta
Każda usługa ma własne konto i tylko te prawa, których używa. Żadne nie jest administratorem serwera ani domeny. Nie ma relacji zaufania między domenami, a w konfiguracji nie ma żadnego hasła.

Pełna lista kont, ich praw w Windows, w bazie i w AD jest w [Wdrożenie: konta i uprawnienia](instalacja.md#4-konta-i-uprawnienia). W skrócie: agent nie ma dostępu do bazy, odbiór tylko dopisuje eventy, panel tylko je czyta, a usuwa dane tylko człowiek, poleceniem na serwerze i z osobnym hasłem do bazy.

Prawa wymusza baza, nie aplikacja. Pilnują tego testy wykonywane na obu silnikach.

### Odczyt użytkowników i GPO
Synchronizacja katalogu jest opcjonalna. Gdy działa, w każdej domenie loguje się jednym z trzech sposobów, wybranym w panelu:
- **certyfikat** (zalecany bez zaufania): zwykłe konto tylko w Domain Users, bez hasła, które ktokolwiek zna; certyfikat jest przypisany po wystawcy i numerze seryjnym, więc inny certyfikat na tę samą nazwę nie zadziała; klucz leży na serwerze WEC i nie da się go wyeksportować,
- **login i hasło**: zwykłe konto tylko w Domain Users; hasło panel szyfruje kluczem publicznym certyfikatu serwera WEC, więc w bazie jest tylko szyfrogram, a odczyta je wyłącznie agent; do przeglądarki nie wraca; zmianę zapisuje dziennik panelu, bez hasła,
- **konto usługi agenta** (gMSA): tylko w domenach, które ufają domenie serwera WEC; nie ma żadnego dodatkowego konta ani hasła.

Konfigurację synchronizacji zmienia wyłącznie grupa administratorów z AD. Usługa odbioru widzi z ustawień panelu tylko ten jeden wpis (widok w bazie), a nie całą tabelę.

## Łącza
Wszystkie porty i kierunki: [Wdrożenie: ruch sieciowy](instalacja.md#3-ruch-sieciowy).

- **Agent -> odbiór:** TLS z certyfikatami obu stron. Odbiór przyjmuje tylko nazwy z `AllowedAgents` podpisane przez wskazane CA i nieunieważnione, a zapora tylko adres agenta. Obie strony sprawdzają listę CRL. Gdy nie da się jej pobrać, połączenie jest odrzucane, a eventy czekają u agenta. Windows trzyma pobraną listę w pamięci do jej wygaśnięcia, więc unieważnienie działa dopiero po tym czasie; od razu działa usunięcie nazwy z `AllowedAgents` i restart odbioru. Wyłączenie sprawdzania: `Ingest:CheckCertificateRevocation` i `Agent:CheckCertificateRevocation`.
- **Agent -> kontrolery (opcjonalne):** LDAPS, StartTLS albo LDAP z podpisem i szyfrowaniem Kerberos/NTLM; wybór w panelu, osobno dla każdej domeny.
- **Panel:** SSO wyłącznie Kerberos, NTLM jest odrzucany. Formularz ma limit prób: 5 na konto i 20 na adres w 15 minut. Sesja: 10 godzin, 60 minut bezczynności; wylogowanie unieważnia ją na serwerze, także w kopii ciasteczka. Odebranie grupy w AD działa najpóźniej po 2 minutach od odświeżenia członkostwa.
- **Treść GPO (opcjonalna):** skrypt na kontrolerze działa jako SYSTEM, tylko czyta i niczego nie wysyła sam; zdarzenia zabiera WEF. Plik skryptu i jego stan zmieniają tylko administratorzy. Łącza w SYSVOL są pomijane, żeby nie dało się kazać mu odczytać innych plików. Serwer przyjmuje treść tylko od kontrolerów znanych z katalogu. Kto przejmie kontroler domeny, może treść sfałszować albo zatrzymać.
- **Panel -> powiadomienia (opcjonalne):** hasło SMTP tylko po STARTTLS, webhook tylko po HTTPS i bez śledzenia przekierowań. Wiadomości zawierają nazwy kont i domen, więc kanał bez szyfrowania wybieraj tylko w zaufanej sieci. Hasło SMTP, adres webhooka i klucz podpisu leżą w bazie zaszyfrowane kluczem panelu; panel ich nie pokazuje i nie wyśle zapisanego hasła na inny serwer. Kanały zmienia tylko `ADMonitoring-Admins`, a zmiany i próby są w dzienniku.

- **Serwery plików (opcjonalne):** na serwerze plików nic nie działa. Dostaje GPO z audytem i wpis audytu na folderach, a zdarzenia zabiera WEF. ADMonitoring nie ma do niego żadnych praw i nie widzi treści plików. Ścieżki i nazwy plików bywają poufne: widzi je każdy z odczytem danej domeny.

## Niezmienność i usuwanie
- Zapisanego eventu nikt nie zmieni ani nie usunie pojedynczo, także konto utrzymania.
- Utrzymanie wykonuje tylko zdefiniowane operacje: aktualizacja schematu, partycje, archiwizacja. Na stałe nie usuwa niczego.
- Przed usunięciem z głównej bazy archiwizacja sprawdza, czy w archiwum jest każdy event z identycznym XML.
- Każda operacja trafia do dziennika utrzymania. Wpis zawiera skrót poprzedniego, więc usunięcie lub poprawienie wpisu widać w panelu. Kopia idzie do dziennika Windows.
- Gotowe raporty i podpisy pod nimi są tylko do dopisywania: konto panelu nie ma prawa ich zmienić ani usunąć. Podpis obejmuje skrót SHA-256 raportu. Administrator bazy może je zmienić razem ze skrótem, więc raport dla audytora warto też wysłać lub zachować poza serwerem.
- Działania użytkowników panelu (logowania, odmowy, eksport, role, reguły, powiadomienia, raporty) są w osobnym dzienniku, też tylko do dopisywania.

### Usuwanie danych
Dane usuwa i politykę retencji zmienia wyłącznie polecenie `ADMonitoring.Server.exe purge`, uruchamiane ręcznie na serwerze. Potrzebne są naraz:
- członkostwo w grupie AD `ADMonitoring-Czyszczenie`, domyślnie pustej; administrator panelu ani serwera nie dostaje go automatycznie,
- prawo uruchomienia programu na serwerze ADMonitoring (administrator tego serwera).

Polecenie działa na koncie Windows tej osoby. Nie ma wspólnego hasła ani opcji podania nazwiska. SYSTEM, konta komputerów i gMSA baza odrzuca, więc zadanie harmonogramu na takim koncie nic nie usunie.

Rola `admon_purge` nie czyta eventów. Może jedynie wywołać funkcje bazy: policzyć miesiące, usunąć cały miesiąc (nigdy bieżący) i zmienić politykę. **Wpis do dziennika robi sama funkcja**, w tej samej transakcji: co, dlaczego i na jakim koncie. Dotyczy to też wywołania z pominięciem programu. Bez powodu i bez wpisu nic się nie zmieni. Kopię w dzienniku Windows zapisuje program.

Dodanie kogoś do tej grupy albo do `ADMonitoring-Admins` daje alert „Dodanie do grupy uprzywilejowanej”, o ile domena tych grup jest monitorowana.

## Przed czym to nie chroni
To ważne przy ocenie, ile warte są dane jako dowód.

### Administrator serwera bazy
Kto ma prawa administratora na serwerze aplikacji (także Domain Admin jego domeny), może zatrzymać usługi, podmienić program, przejąć konto utrzymania albo skasować pliki bazy. Żadna blokada w bazie go nie zatrzyma. To samo dotyczy administratora SQL Servera.

Co pomaga: ograniczenie liczby administratorów serwera aplikacji i traktowanie go jak kontrolera domeny, kopie zapasowe poza zasięgiem tych osób, wysyłanie kopii eventów do niezależnego systemu. W dzienniku WEC zostają też oryginały z ostatnich 30 dni, na innym serwerze i w innej domenie.

**Konto utrzymania** nie jest właścicielem bazy. Kto je przejmie, przeczyta eventy, dopisze coś do archiwum i może zlecić przeniesienie miesiąca, któremu według polityki minął termin, nie kopiując go wcześniej. Taki miesiąc zniknie, ale zostanie wpis z liczbą eventów. Młodszych miesięcy, dziennika, polityki i samego archiwum nie ruszy.

**Konto schematu** (`gmsa-admonsch$`) jest właścicielem baz (na SQL Serverze `db_owner`) i może wyłączyć zabezpieczenia. Żadna stale działająca usługa go nie używa; `ADMonitoringSchema` startuje tylko z instalatora. Hasło tego konta może pobrać wyłącznie serwer aplikacji, więc administrator tego serwera i tak je zdobędzie. Tego ryzyka nie da się usunąć w tej samej bazie; pomaga tylko kopia poza nią.

### Przejęty panel
Panel nie ma żadnej drogi do usunięcia ani zmiany eventów, także z uprawnieniami administratora. Kto go przejmie, może jednak czytać wszystkie dane, zmieniać reguły, zamykać alerty i wyłączyć powiadomienia. Zmiany zapisuje dziennik panelu, którego panel nie może poprawić, ale przejęty panel może go pominąć.

### Jedna osoba z dwoma kontami
Zasada dwóch osób porównuje konta, nie ludzi. Kto może dopisać konto do `ADMonitoring-Admins`, obejdzie ją drugim kontem. Takie dopisanie jest zdarzeniem w AD i samo trafia do bazy.

### CA ma władzę nad wszystkimi lasami
CA z jednego lasu trzeba dodać do NTAuth w każdym pozostałym lasie, bo bez tego konto synchronizacji nie zaloguje się certyfikatem. Skutek uboczny: **kto przejmie to CA, może wystawić certyfikat logowania także do pozostałych lasów**, w praktyce na konto ich administratora. Mimo braku zaufania między domenami powstaje więc zależność od lasu z CA.

Co pomaga: serwer CA chroniony jak kontroler domeny, szablony tylko dla Domain Admins i Enterprise Admins (tak ustawia je `ca-szablony.ps1`), dostęp do klucza CA tylko przez HSM. Jeśli takie ryzyko jest nie do przyjęcia, można zrezygnować z NTAuth i synchronizacji w danym lesie: eventy będą zbierane dalej, zabraknie listy kont, GPO i raportów o kontach.

Dostęp do CA nie jest potrzebny ADMonitoring do pracy: szablony czyta zwykłe konto synchronizacji z AD, a zdarzenia CA przychodzą przez WEF, tak jak z kontrolerów. Bazy urzędu nie czytamy, bo wymagałoby to praw na samym CA.

### Wyłączony audyt
Aplikacja widzi tylko to, co zapisał kontroler. Wyłączenie audytu jest zdarzeniem (4719) i tworzy alert, a ciszę z serwera zgłasza osobna reguła.

Administrator serwera plików może zdjąć audyt z folderu albo wyczyścić dziennik. Oba działania tworzą alert, o ile WEF zdążył je przesłać. Pliki audytu zebrane wcześniej są już w bazie. Kto ma fizyczny dostęp do dysku albo kopii zapasowej, odczyta pliki bez śladu.
