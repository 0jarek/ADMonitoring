# Bezpieczeństwo

## Konta
Każda usługa ma własne konto i tylko te prawa, których używa. Żadne nie jest administratorem serwera ani domeny. Nie ma relacji zaufania między domenami, a w konfiguracji nie ma żadnego hasła.

Pełna lista kont, ich praw w Windows, w bazie i w AD jest w [Wdrożenie: konta i uprawnienia](instalacja.md#4-konta-i-uprawnienia). W skrócie: agent nie ma dostępu do bazy, odbiór tylko dopisuje eventy, panel tylko je czyta, a usuwać całe miesiące może wyłącznie utrzymanie.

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

## Niezmienność i usuwanie
- Zapisanego eventu nikt nie zmieni ani nie usunie pojedynczo, także konto utrzymania.
- Utrzymanie wykonuje tylko zdefiniowane operacje: aktualizacja schematu, partycje, archiwizacja i usunięcie miesiąca zgodnie z polityką, wykonanie zatwierdzonego wniosku.
- Przed usunięciem z głównej bazy archiwizacja sprawdza, czy w archiwum jest każdy event z identycznym XML.
- Każda operacja trafia do dziennika utrzymania. Wpis zawiera skrót poprzedniego, więc usunięcie lub poprawienie wpisu widać w panelu. Kopia idzie do dziennika Windows.
- Działania użytkowników panelu (logowania, odmowy, eksport, role, reguły, wnioski) są w osobnym dzienniku, też tylko do dopisywania.

### Dwóch administratorów
Zmiana polityki retencji i usunięcie danych wcześniej, niż mówi polityka, wymagają wniosku z uzasadnieniem i zatwierdzenia przez **inną** osobę z `ADMonitoring-Admins` w ciągu 7 dni. Że to druga osoba, sprawdza baza. Przed wykonaniem usługa utrzymania sprawdza w AD, czy obie osoby nadal są w tej grupie.

Zatwierdzony wniosek czeka 24 godziny (`Maintenance:ExecutionDelayHours`). Usługa utrzymania zapisuje to od razu w swoim dzienniku i w dzienniku Windows, a każda osoba z `ADMonitoring-Admins` może w tym czasie wniosek cofnąć.

Rola „administrator” nadana w panelu nie wystarcza. Wyłączenie zasady jest możliwe tylko przy pierwszej instalacji i zapisuje się na stałe.

## Przed czym to nie chroni
To ważne przy ocenie, ile warte są dane jako dowód.

### Administrator serwera bazy
Kto ma prawa administratora na serwerze aplikacji (także Domain Admin jego domeny), może zatrzymać usługi, podmienić program, przejąć konto utrzymania albo skasować pliki bazy. Żadna blokada w bazie go nie zatrzyma. To samo dotyczy administratora SQL Servera.

Co pomaga: ograniczenie liczby administratorów serwera aplikacji i traktowanie go jak kontrolera domeny, kopie zapasowe poza zasięgiem tych osób, wysyłanie kopii eventów do niezależnego systemu. W dzienniku WEC zostają też oryginały z ostatnich 30 dni, na innym serwerze i w innej domenie.

Na SQL Serverze konto utrzymania ma dodatkowo możliwość `TRUNCATE`, której wyzwalacz nie zablokuje.

### Przejęty panel
O tym, kto składa i kto zatwierdza wniosek, baza dowiaduje się od panelu. Kto przejmie konto usługi panelu, może podać dwóch prawdziwych administratorów i sam zatwierdzić usunięcie danych. Zasada dwóch osób tego nie wykryje. Zostaje 24 godziny na reakcję: wpis usługi utrzymania w dzienniku Windows `<SERWER>` (źródło `ADMonitoringMaintenance`, identyfikator 1000) powstaje poza panelem. Warto przesyłać go na WEC lub do innego systemu i ustawić na nim powiadomienie. Przejęty panel nie cofnie wniosku za administratora, więc wtedy trzeba zatrzymać usługę `ADMonitoringMaintenance`.

### Jedna osoba z dwoma kontami
Zasada dwóch osób porównuje konta, nie ludzi. Kto może dopisać konto do `ADMonitoring-Admins`, obejdzie ją drugim kontem. Takie dopisanie jest zdarzeniem w AD i samo trafia do bazy.

### CA ma władzę nad wszystkimi lasami
CA z jednego lasu trzeba dodać do NTAuth w każdym pozostałym lasie, bo bez tego konto synchronizacji nie zaloguje się certyfikatem. Skutek uboczny: **kto przejmie to CA, może wystawić certyfikat logowania także do pozostałych lasów**, w praktyce na konto ich administratora. Mimo braku zaufania między domenami powstaje więc zależność od lasu z CA.

Co pomaga: serwer CA chroniony jak kontroler domeny, szablony tylko dla Domain Admins i Enterprise Admins (tak ustawia je `ca-szablony.ps1`), dostęp do klucza CA tylko przez HSM. Jeśli takie ryzyko jest nie do przyjęcia, można zrezygnować z NTAuth i synchronizacji w danym lesie: eventy będą zbierane dalej, zabraknie listy kont, GPO i raportów o kontach.

### Wyłączony audyt
Aplikacja widzi tylko to, co zapisał kontroler. Wyłączenie audytu jest zdarzeniem (4719) i tworzy alert, a ciszę z serwera zgłasza osobna reguła.
