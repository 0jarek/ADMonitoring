# Instrukcja panelu

Wejście: `https://<serwer panelu>`. „Zaloguj kontem Windows” używa konta, na którym pracujesz; formularz służy do zalogowania się innym kontem albo z komputera spoza domeny.

U góry każdej strony są: wyszukiwarka, wybór domen i zakres czasu. Zakres jest zapisany w adresie strony, więc link wysłany koledze pokaże mu to samo, o ile ma prawo do tych domen. Godziny są w strefie Twojego komputera, w eksporcie CSV w UTC.

## Ustawienia: język, data, godzina
**Ustawienia** (lewy dolny róg, pod nazwą konta) zmieniają wygląd w tej przeglądarce:

| Ustawienie | Wybór | Domyślnie |
|---|---|---|
| Język | polski, angielski | polski |
| Format daty | `DD.MM.YYYY`, `YYYY-MM-DD`, `DD/MM/YYYY`, `MM/DD/YYYY`, `DD-MM-YYYY`, `YYYY.MM.DD` | `DD.MM.YYYY` |
| Format godziny | 24-godzinny z sekundami albo bez, 12-godzinny (AM/PM) z sekundami albo bez | `HH:mm:ss` |
| Motyw | systemowy, ciemny, jasny | systemowy |

Język można też zmienić na stronie logowania („English” pod formularzem). Język dotyczy całego panelu, także alertów, opisów reguł, komunikatów błędów i nagłówków eksportu CSV. Alerty sprzed wersji 1.1.0 mają zapisany tylko tekst polski; panel tłumaczy je przy wyświetlaniu według znanych wzorców. Po polsku zostają wpisy w dziennikach panelu i utrzymania.

## Strony
| Strona | Do czego |
|---|---|
| **Przegląd** | co dzieje się teraz: alerty, zmiany w czasie, błędne logowania, blokady, najaktywniejsi |
| **Alerty** | lista do obsłużenia, z notatkami i historią (niżej: Obsługa alertu) |
| **Zdarzenia** | wyszukiwarka wszystkich eventów; filtry można zapisać i udostępnić |
| **Logowania** | udane i nieudane, przyczyny błędów, skąd, o jakich porach |
| **Konta i grupy** | użytkownicy, komputery i grupy z AD, także usunięte |
| **Zasady grupy** | GPO: gdzie podlinkowane, kto i kiedy zmienił |
| **Certyfikaty** | szablony i ich słabości, urzędy certyfikacji, wydane i unieważnione certyfikaty |
| **Pliki** | kto utworzył, zmienił, usunął lub odczytał plik na serwerze plików (gdy włączono) |
| **Raporty** | raporty okresowe i dla audytora (SOX, ISO 27001, PCI DSS, NIS2, RODO) oraz gotowe zestawienia, np. kto ma uprawnienia administracyjne, konta nieaktywne, hasła bez wygasania |
| **Zbieranie danych** | czy agent, serwery i synchronizacja działają |
| **Administracja** | role, reguły alertów (także własne), synchronizacja katalogu AD, retencja, dziennik panelu |

## Śledzenie konta po SID
Nazwę konta można zmienić, SID zostaje. Kliknięcie w nazwę otwiera stronę tożsamości, a na niej: wszystkie nazwy, pod którymi ten SID występował, co to konto robiło, co z nim robiono, skąd się loguje, grupy (także pośrednie) i historia atrybutów. Działa też dla kont już usuniętych, jeśli istniały po uruchomieniu systemu.

Część eventów, np. błędne hasło w NTLM, zawiera samą nazwę. Wtedy SID jest dopasowany z katalogu AD i w szczegółach jest to zaznaczone.

## Od zdarzenia do historii
Kliknij wiersz, żeby zobaczyć szczegóły. „Skąd sesja” odnajduje logowanie, z którego wykonano zmianę, i pokazuje adres. Przyciski **Korelacje** prowadzą dalej: ta sama sesja, wykonawca godzinę przed i po, historia celu, ten sam adres IP, ten komputer 5 minut przed i po.

Przy zmianie uprawnień widać różnicę: komu, co nadano lub odebrano i które prawa są niebezpieczne.

Przykład: ktoś dodał konto do Domain Admins.
1. Alert -> **Pokaż zdarzenia** -> zdarzenie.
2. „Skąd sesja”: adres komputera wykonawcy.
3. **Ta sama sesja**: co jeszcze zrobił w tym logowaniu.
4. **Historia członka**: co dodane konto robiło od tej chwili.
5. **Ten sam adres IP**: jakie inne konta używały tego komputera.

### Kopiowanie eventu
Przy opisie z Windows i przy oryginalnym XML są dwa przyciski:
- **kopiuj**: tekst bez zmian;
- **kopiuj zanonimizowane**: kopia do wysłania na zewnątrz, np. do dostawcy, na forum albo do zgłoszenia.

Anonimizacja zastępuje SID-y domen, nazwy kont, grup, komputerów i domen (NetBIOS, DNS, DN), adresy IP, nazwy zadań i usług oraz atrybuty z danymi osobowymi (imię, nazwisko, e-mail, telefon, opis...). Zostają nazwy wbudowane (SYSTEM, Administrator, Domain Admins...), numery RID, GUID-y, kody błędów i czasy, bo nic nie zdradzają, a są potrzebne do analizy.

Zamienniki są stałe: to samo konto ma ten sam zamiennik (np. `user-5ba47d72`) w każdym evencie i w opisie z Windows, a NetBIOS i DNS tej samej domeny dostają ten sam znacznik (`DOM-416E71AE`, `dom-416e71ae.test`). Adresy z jednej podsieci zostają w jednej podsieci. Zamienniki powstają z tajnego klucza tej instalacji (HMAC-SHA256): bez niego nie da się ich odwrócić ani zgadnąć, sprawdzając popularne nazwy.

Anonimizacja rozpoznaje dane po polach eventu i po znanych domenach. Wolny tekst, np. adres e-mail z obcej domeny w opisie, może zostać bez zmian, więc przed wysłaniem przejrzyj kopię. Zanonimizowany XML widzi ta sama rola co oryginalny (Audytor), opis z Windows także pozostałe role.

## Wybrane reguły
- **Odnowiony wiek hasła bez zmiany hasła** (wysoka): ktoś zaznaczył i zaraz odznaczył „Użytkownik musi zmienić hasło przy następnym logowaniu” albo ustawił `pwdLastSet = -1`. Data ostatniej zmiany hasła przesuwa się na teraz, choć hasło jest stare, więc konto omija politykę wygasania haseł. Ślad to event 4738 z nową datą `PasswordLastSet`, przy którym dla tego konta nie ma 4723, 4724 ani 4720. Poziom jest wysoki, bo żaden zwykły proces tego nie wymaga, a stare, być może wykradzione hasło działa dalej.

## Reguły własne i podgląd reguł wbudowanych
**Administracja > Reguły alertów** ma dwie części.

**Reguły wbudowane** działają od instalacji. Można je wyłączyć i zmienić im próg oraz okno. **Szczegóły** pokazują, z czego reguła się składa: jakie zdarzenia, jakie warunki i kiedy powstaje alert. Reguły wbudowanej nie zmienia się wprost, żeby zawsze było wiadomo, jak działa. Zamiast tego **Utwórz kopię** tworzy regułę własną z tymi samymi warunkami, a w kopii zmienisz już wszystko. Kopia działa obok oryginału, więc jeśli ma go zastąpić, wyłącz oryginał. Kilku reguł nie da się skopiować, bo nie są prostym filtrem eventów: porównują listy uprawnień (niebezpieczne uprawnienia), łączą dwa zdarzenia w kolejności (logowanie po serii błędów, konto utworzone i szybko usunięte), sprawdzają brak innych zdarzeń (odnowiony wiek hasła) albo patrzą na stan agenta i źródeł. Ich szczegóły opisują, jak działają.

**Reguły własne** tworzysz przyciskiem **Dodaj alert**. Panel najpierw pyta, o czym chcesz wiedzieć:

| Wybór | Alert przy |
|---|---|
| Zmiana grupy, konta, komputera lub OU | każdej zmianie wskazanego obiektu albo wszystkiego, co leży w OU: atrybuty, członkowie, nazwa, przeniesienie, usunięcie |
| Dodanie lub usunięcie członka grupy | zmianie składu wskazanej grupy; opcja **także grupy, które do niej należą** obejmuje grupy zagnieżdżone |
| Działania wskazanej osoby lub konta | zmianach w AD zrobionych przez to konto |
| Logowanie wskazanego konta | udanym logowaniu, np. konta awaryjnego |
| Seria nieudanych logowań | wielu błędach w krótkim czasie, z własnym progiem albo tylko dla wskazanych kont |
| Zmiana konkretnego atrybutu AD | zmianie np. `servicePrincipalName` |
| Kopia reguły wbudowanej | tym samym co oryginał, z Twoimi zmianami |
| Od zera | dowolnych zdarzeniach i warunkach |

Potem uzupełniasz tylko to, co potrzebne, zwykle wskazujesz obiekt. Wyszukiwarka podpowiada obiekty z katalogu AD z ich domeną; można też wpisać nazwę, `DOMENA\nazwa`, SID, DN albo wzorzec, w którym `*` zastępuje dowolny ciąg (`svc-*`).

**Alarmuj o takich zdarzeniach** w szczegółach zdarzenia otwiera ten sam formularz już wypełniony na podstawie tego zdarzenia. Usuń warunki, które nie mają znaczenia, albo dodaj jednym kliknięciem proponowane, np. „tylko gdy robi to…”. Przycisk widzi administrator panelu.

**Dodaj warunek** zawęża regułę. Wszystkie warunki muszą być spełnione naraz, a kilka wartości w jednym warunku znaczy „lub”:

| Warunek | Znaczenie |
|---|---|
| Kto to zrobił, Czego dotyczy, Kogo dodano lub usunięto | **tylko wskazane**, **z wyjątkiem**, **należy do grupy** (także przez zagnieżdżone; pasuje też sama grupa), **leży w OU** (razem z OU w środku), **bez komputerów i SYSTEM-u** |
| Gdzie | domena, tylko kontrolery domeny, komputer, na którym powstał event (`*-DC*`) |
| Szczegóły zdarzenia | wynik, zmieniony atrybut AD, numer eventu Windows, dowolne pole eventu (np. pole danych `TicketEncryptionType = 0x17`) |

**Jak często** decyduje o liczbie alertów:
- **za każdym razem**: jeden alert na zdarzenie,
- **zbierz powtórzenia w jeden alert**: najwyżej jeden alert na podany czas, osobno np. dla każdego obiektu,
- **dopiero gdy będzie ich dużo**: alert po przekroczeniu progu, np. 10 zdarzeń w 10 minut. Dopóki seria trwa, to jeden alert.

**Gdyby alert działał od 7 dni** sam liczy, ile alertów dałaby reguła, i pokazuje przykłady. Ostrzega, gdy byłoby ich za dużo. Przy bardzo częstych zdarzeniach sprawdza tylko 5000 najnowszych (500, gdy warunek dotyczy danych eventu) i podaje, od kiedy.

Nazwa podpowiada się sama; możesz wpisać własną. Reguła nie może obejmować wszystkich eventów: trzeba wskazać zdarzenia, atrybut albo numer eventu.

Warto wiedzieć:
- Warunki „należy do grupy” i położenie w OU kont i grup z eventów 47xx biorą dane z katalogu AD, więc potrzebna jest synchronizacja katalogu. Bez niej OU działa tylko dla zmian w AD (5136-5141), bo te eventy podają DN obiektu. Grupa podstawowa (np. Domain Users) nie jest liczona jako członkostwo.
- Skład grup jest taki, jak w ostatniej synchronizacji (domyślnie co godzinę).
- Reguła z progiem liczy eventy od uruchomienia usługi panelu. Po restarcie okno zaczyna się od nowa, więc seria rozciągnięta na restart może nie dać alertu.
- Reguła działa od zapisania; nie przegląda wstecz eventów sprzed zapisu.
- Zapis, zmiana i usunięcie reguły trafiają do dziennika panelu. Usunięcie reguły nie usuwa alertów, które już utworzyła.

### Eksport i import
**Eksportuj wszystkie (ZIP)** pobiera archiwum, w którym każda reguła własna ma osobny plik JSON, a **Eksportuj** przy regule tylko tę jedną. **Importuj** wczytuje taki ZIP albo jeden lub kilka plików JSON, także z innej instalacji. Najpierw pokazuje, co się stanie z każdą regułą, i nic nie zapisuje, dopóki nie potwierdzisz. Jeśli ktoś zmieni reguły po tym podglądzie, import niczego nie zapisze i pokaże nowy podgląd.

- Gdy reguła o tym samym id albo nazwie już jest, wybierasz: zostawić obecną, zastąpić ją albo dodać kopię. Identyczne reguły są pomijane.
- **Wczytaj jako wyłączone** pozwala najpierw sprawdzić reguły, np. w podglądzie z ostatnich 7 dni.
- Panel ostrzega, gdy reguła dotyczy domeny lub SID-u, których ten serwer nie zna: taka reguła nie zadziała, dopóki nie wskażesz obiektów z tej instalacji.
- Reguły wbudowane i ich progi nie wchodzą do eksportu.

Format opisuje [format-regul.md](format-regul.md).

## Obsługa alertu
Alert ma jeden z czterech statusów: **Nowy** → **W toku** → **Zamknięty** albo **Fałszywy alarm**. Przyciski pod notatką zmieniają status, a każdy ma pod spodem jedno zdanie o tym, co zrobi:

| Przycisk | Co robi |
|---|---|
| **Zajmę się tym** | status „W toku” i Twoja nazwa przy alercie, żeby inni wiedzieli, że ktoś go już sprawdza |
| **Wyjaśnione, zamknij** | sprawdzone: zmiana była zamierzona albo problem usunięto; alert znika z listy nowych |
| **Fałszywy alarm** | reguła zadziałała niepotrzebnie; takie alerty są na osobnej zakładce, co pomaga dostroić reguły |
| **Tylko dodaj notatkę** | przy alercie „W toku”: dopisuje notatkę bez zmiany statusu |
| **Otwórz ponownie** | przy zamkniętym alercie: wraca do „W toku” i przypisuje go Tobie |

Notatka nie jest obowiązkowa, ale zostaje w historii alertu razem z nazwą osoby i godziną. Alerty obsługuje rola Operator i wyższe; ✕ w prawym górnym rogu tylko zamyka panel ze szczegółami.

### Wiele alertów naraz
Zaznacz alerty na liście albo wszystkie widoczne polem w nagłówku tabeli. Filtry ważności i reguły zawężają zaznaczenie, więc wszystkie alerty jednej reguły zamkniesz tak: wybierz regułę, zaznacz wszystkie, **Wyjaśnione, zamknij**. Wspólna notatka trafia do historii każdego z nich.

- Filtry i liczniki obejmują wszystkie alerty. Lista ma strony po 500 i tyle można zmienić za jednym razem; zaznaczenie dotyczy tylko widocznej strony.
- Alert, do którego po zaznaczeniu doszły nowe zdarzenia albo który ktoś zmienił, zostaje bez zmian, a panel podaje, ile takich było. Tak samo działa zamykanie pojedynczego alertu: panel pokaże wtedy jego aktualny stan. Wziąć alert i dopisać notatkę można mimo nowych zdarzeń.
- Pola wyboru są tylko przy alertach z domen, w których masz rolę Operator lub wyższą.

## Treść zmian GPO
Na stronie zasady (**Zasady grupy** > nazwa) sekcja **Co się zmieniło w ustawieniach** pokazuje każde ustawienie przed zmianą i po niej, a **Obecne ustawienia** ostatni znany stan. Potrzebny jest skrypt na kontrolerach: [Wdrożenie: treść GPO](instalacja.md#510-treść-gpo-opcjonalnie).

- Obejmuje rejestr (szablony administracyjne), zabezpieczenia, prawa użytkowników, audyt, skrypty i preferencje. Nazwy ustawień rejestru to klucze, nie opisy z edytora. Ze skryptów i instalatorów widać tylko to, że plik się zmienił (rozmiar i SHA-256).
- „Wersję podnosił” to osoba ze zdarzeń AD z tego samego czasu. Sama treść nie mówi, kto ją zapisał.
- **Z pominięciem edytora**: pliki się zmieniły, a numer wersji nie. Edytor zasad zawsze go podnosi, więc ktoś zmienił pliki w SYSVOL bezpośrednio. Powstaje alert krytyczny, a wykonawcy trzeba szukać w logowaniach na kontroler.
- Alert **Groźna zmiana w treści GPO** powstaje przy zmianie skryptów, zadań, usług, praw użytkowników, członków grup, audytu, instalacji programów i ustawień zabezpieczeń (np. Defender, zapora, autostart).
- Hasła z preferencji (`cpassword`) nie są zapisywane; widać tylko, że się zmieniły. Inne wartości, także wpisane przez kogoś w rejestrze jawnie, widzi każdy z odczytem domeny, tak jak każdy użytkownik domeny widzi je w SYSVOL.

## Certyfikaty
Certyfikat z AD CS może zastąpić hasło: kto dostanie certyfikat wystawiony na administratora, zaloguje się jako on, także po zmianie hasła. Strona **Certyfikaty** odpowiada na dwa pytania: czy któryś szablon na to pozwala i czy ktoś to zrobił.

**Szablony.** Panel ocenia każdy szablon po synchronizacji katalogu. Kliknięcie w szablon pokazuje, na czym polega słabość, kto może z niej skorzystać i jak ją usunąć.

| Waga | Kiedy |
|---|---|
| Krytyczna | szablon wydaje któryś urząd, a skorzystać może każdy użytkownik lub komputer |
| Wysoka | skorzystać mogą tylko wymienione konta lub grupy spoza administratorów, albo atak wymaga dodatkowego warunku |
| Średnia | wymieniona grupa i dodatkowy warunek, albo zwykłe konto może zmienić szablon, którego nikt nie wydaje |
| Niska | żaden urząd nie wydaje tego szablonu |

**Alerty.** Samo wydanie certyfikatu nie tworzy alertu. Tworzą go:

| Alert | Kiedy |
|---|---|
| Certyfikat na cudze konto | nazwa w certyfikacie (UPN, DNS, SID) należy do kogoś innego niż wnioskodawca, a certyfikatem można się logować. Krytyczny, gdy celem jest administrator lub kontroler domeny; o stopień niżej, gdy wnioskował administrator |
| Certyfikat, który pozwala działać za innych | wydano certyfikat agenta rejestracji albo bez ograniczenia zastosowań |
| Niebezpieczny szablon | pojawiła się lub zmieniła słabość krytyczna albo wysoka |
| Nowy urząd zaufany do logowania | zmieniono NTAuthCertificates |
| Zmiana ustawień urzędu | uprawnienia, konfiguracja, audyt, usunięcie wpisów z bazy. Krytyczny, gdy urząd zaczyna przyjmować dowolną nazwę z wniosku (ESC6) |
| Zmiana szablonu certyfikatu | utworzenie, edycja, usunięcie, opublikowanie |

Unieważnienia, odmowy i zwykłe wydania są w **Zdarzeniach**, w kategorii Certyfikaty. W szczegółach przycisk **Ten sam certyfikat** łączy wydanie z unieważnieniem.

- Serwer, który wydaje certyfikaty innym (NDES, Intune, systemy kart), z natury wnioskuje w cudzym imieniu. Zwykłe cele łączą się w jeden alert na dobę dla danego konta i szablonu, a administratorzy i kontrolery zawsze dostają osobny.
- Panel nie widzi ustawień zapisanych tylko na serwerze urzędu: nazwy z atrybutów wniosku (ESC6), menedżerów urzędu (ESC7), strony certsrv (ESC8), wniosków bez szyfrowania (ESC11). Zauważy ich **zmianę** wykonaną konsolą urzędu, ale nie stan zastany ani wpis zmieniony wprost w rejestrze.

## Pliki
Strona **Pliki** jest osobna, bo operacji na plikach jest dużo więcej niż zdarzeń z AD. Włącza ją [instalacja](instalacja.md#513-serwery-plików-opcjonalnie).

- **Folder z zawartością** szuka w folderze i wszystkim pod nim, **Ścieżka zawiera** po fragmencie nazwy, także `*.xlsx`.
- Kliknięcie w wiersz pokazuje szczegóły i historię pliku. Przy zmianie uprawnień widać, komu co dodano i odebrano.
- **Skąd** to adres komputera użytkownika. „Na serwerze” znaczy, że ktoś pracował na samym serwerze; obok jest nazwa programu.
- Powtórne zapisy tego samego pliku przez tę samą osobę łączą się w jeden wpis na 5 minut, odczyty na 15 minut. Liczba powtórzeń jest przy wpisie.
- **Odczyty** widać tylko w folderach, w których włączono ich audyt. Odczyt to także kopiowanie i podgląd pliku.
- Po zmianie nazwy widać starą nazwę i folder docelowy. **Nowej nazwy Windows nie zapisuje.**

**Foldery pod nadzorem** (tylko `ADMonitoring-Admins`): alert, gdy w folderze zrobi coś osoba spoza listy. Przykład: folder `D:\Dane\Kadry`, działanie **Odczyt**, bez alertu dla grupy `Kadry`. Gdy nie da się ustalić grup danej osoby, alert powstaje.

| Alert | Kiedy |
|---|---|
| Masowa zmiana lub usuwanie | jedna osoba w krótkim czasie zmienia lub usuwa wiele plików, np. program szyfrujący |
| Masowy odczyt | jedna osoba w krótkim czasie czyta wiele plików |
| Folder pod nadzorem | działanie osoby spoza listy |
| Wiele odmów | ktoś próbuje otwierać pliki, do których nie ma praw |
| Dostęp dla szerokiej grupy | plik lub folder otwarto dla wszystkich lub wszystkich użytkowników domeny |
| Ograniczony audyt | zdjęto audyt z folderu albo wyczyszczono dziennik |
| Zmiana udziału | utworzenie, zmiana, usunięcie |
| Serwer plików milczy | od dawna nic nie przyszło |

Progi są w **Administracja > Reguły**.

## Powiadomienia
**Administracja > Powiadomienia > Dodaj kanał**. Kanałów może być do 20, każdy z własnym progiem ważności, domenami, regułami i językiem.

| Rodzaj | Co wysyła |
|---|---|
| E-mail | wiadomość przez Twój serwer SMTP: STARTTLS albo bez szyfrowania; bez logowania, z hasłem lub kontem usługi panelu. Port 465 (szyfrowanie od pierwszego bajtu) nie jest obsługiwany |
| Teams, Slack lub webhook | karta na kanale albo JSON do własnego systemu, tylko po HTTPS. Do JSON można dodać klucz: nagłówek `X-ADMonitoring-Signature` to `sha256=` i HMAC-SHA256 z tekstu `<X-ADMonitoring-Timestamp>.<treść>` |
| Syslog / SIEM | każdy alert jako osobny wpis RFC 5424 albo CEF, przez TLS, TCP lub UDP |

- **Wyślij próbę** sprawdza ustawienia przed zapisaniem.
- Wychodzą alerty utworzone po zapisaniu kanału oraz zamknięte alerty, które otworzyły się ponownie. Kolejne zdarzenia dopisane do tego samego alertu nie wysyłają nowej wiadomości.
- Od 6 alertów naraz e-mail i webhook dostają jedną wiadomość z listą.
- Gdy odbiorca nie odpowiada, panel ponawia przez 24 godziny, coraz rzadziej (najwyżej co 15 minut). Po trzeciej nieudanej próbie powstaje alert **Powiadomienia nie wychodzą**, który dostają pozostałe kanały. Warto więc mieć dwa.
- Po awarii w trakcie wysyłki ta sama wiadomość może przyjść drugi raz. Przez UDP nie wiadomo, czy wpis dotarł.
- Hasła i adresy webhooków panel szyfruje i nigdy ich nie pokazuje. Po zmianie serwera hasło trzeba wpisać ponownie.

## Raporty okresowe i dla audytora
**Raporty > Utwórz raport**: wybierz zestaw, okres (najwyżej 400 dni) i domeny. Wymaga roli Audytor. Członek `ADMonitoring-Admins` może też ustawić **raport cykliczny**: codziennie, co tydzień, co miesiąc albo co kwartał.

| Zestaw | Do czego |
|---|---|
| Ogólny | pełny przegląd zmian i stanu AD |
| SOX | kontrole ogólne IT, odnośniki do COBIT 2019 |
| ISO/IEC 27001:2022 | zabezpieczenia z załącznika A |
| PCI DSS 4.0.1 | wymagania 7, 8 i 10 w części, którą realizuje AD |
| NIS2 | art. 21 ust. 2 i zdarzenia do oceny pod kątem art. 23 |
| RODO | art. 5 ust. 2, art. 32 i 33 |

- **Raport jest materiałem dowodowym, a nie potwierdzeniem zgodności.** Odnośniki pokazują, do którego wymagania sekcja może się przydać. Każdy raport wymienia też, czego nie obejmuje.
- Raport to strona do wydruku (albo zapisu jako PDF z przeglądarki) i paczka CSV. Strona pokazuje do 300 pozycji sekcji, CSV do 20 000; gdy było ich więcej, raport to mówi.
- Uprawnienia administracyjne, konta ryzykowne, zasady haseł oraz stan alertów i agentów są **z chwili utworzenia raportu**, nie z końca okresu. Dlatego do przeglądów dostępu użyj raportu cyklicznego: powstaje zaraz po zakończeniu okresu.
- Raport cykliczny powstaje po 6:00 czasu serwera, żeby spóźnione zdarzenia zdążyły dojść. Pierwszy obejmuje okres, który trwa w chwili zapisania. Po przestoju serwera panel nadrabia zaległe.
- **Podpis**: otwórz raport z listy i wybierz „bez uwag” albo „z uwagami” (wtedy notatka jest obowiązkowa). Zapisuje się konto, czas i skrót SHA-256. Raportów i podpisów nie da się w panelu zmienić ani usunąć. Gdyby ktoś zmienił raport w bazie, skrót się nie zgodzi i panel go nie otworzy.
- Wysyłka idzie przez kanał e-mail z Powiadomień. **Wyłączenie kanału zatrzymuje tylko powiadomienia o alertach**; raporty nadal przez niego wychodzą. Żeby je zatrzymać, usuń wysyłkę z raportu cyklicznego. Zaległa wysyłka używa odbiorców i ustawienia załącznika z chwili wysłania, a nie z chwili utworzenia raportu. Domyślnie wiadomość ma tylko liczby i odnośnik; załącznik włącza się osobno, bo raport zawiera nazwy kont i ich uprawnienia.
- Gotowy raport otworzy ten, kto ma rolę co najmniej Audytor we **wszystkich** domenach raportu. Role i dziennik panelu trafiają tylko do raportów utworzonych przez administratora albo harmonogram.

## Wyszukiwanie
- Pole u góry szuka kont, SID-ów, grup, komputerów, adresów i GPO.
- W filtrach nazwa bez gwiazdki musi pasować w całości, `adm*` znajduje początek. Wielkość liter nie ma znaczenia.
- Po archiwizacji starsze eventy są w archiwum; w Zdarzeniach zaznacz „Szukaj też w archiwum”. Wykresy i zestawienia liczą tylko główną bazę.

## Role
Do panelu wpuszcza członkostwo w `ADMonitoring` albo `ADMonitoring-Admins`. Na liście w **Administracja > Dostęp** pierwszy wiersz to zawsze `ADMonitoring-Admins` z rolą Administrator, oznaczony jako „stałe”: te prawa wynikają z członkostwa w grupie AD, więc odbiera się je tylko w AD. Resztę ustawia się tam samodzielnie: wybierz dowolną grupę z domeny logowania, rolę i domeny. Przykład: „Helpdesk” jako operator w jednej domenie i czytelnik w innej to dwa wpisy.

| Rola | Może |
|---|---|
| Odczyt | przeglądać i wyszukiwać |
| Audytor | dodatkowo oryginalny XML, eksport CSV, tworzenie i podpisywanie raportów |
| Operator | dodatkowo obsługa alertów |
| Administrator | wszystko we wszystkich domenach, poza synchronizacją katalogu, powiadomieniami i harmonogramem raportów |

Przy kilku grupach liczy się najwyższa rola w danej domenie. Członkowie `ADMonitoring-Admins` mają zawsze pełne prawa. Po instalacji grupa `ADMonitoring` ma odczyt wszystkich domen; ten wpis można odebrać.

## Retencja i usuwanie
Domyślnie po roku dane same przechodzą do archiwum, całymi miesiącami. W panelu widać je dalej.

Po dwóch latach miesiąc jest „po okresie przechowywania”, ale **sam się nie usuwa**. Dane usuwa osoba z grupy `ADMonitoring-Czyszczenie`, na własnym koncie, w wierszu polecenia administratora na serwerze ADMonitoring. Hasła do bazy nie ma:
```
cd D:\ADMonitoring\server
.\ADMonitoring.Server.exe purge list
.\ADMonitoring.Server.exe purge delete --by-policy --reason "porządki roczne"
.\ADMonitoring.Server.exe purge delete --before 2025-01 --reason "decyzja nr 12"
.\ADMonitoring.Server.exe purge policy --archive 12 --keep 36 --reason "nowa polityka"
```
- `list` pokazuje miesiące i liczbę eventów, niczego nie zmienia.
- `delete` pokazuje, co zniknie, i czeka na przepisanie liczby eventów. Bieżącego miesiąca nie usunie. **Usunięcia nie da się cofnąć.**
- `policy` zmienia okresy; `never` oznacza „nigdy”.
- Kto usunął, zapisuje baza na podstawie logowania Windows. Zadanie działające jako SYSTEM, konto komputera albo gMSA zostanie odrzucone.
- Po zmianie składu grupy na PostgreSQL uruchom [`konta-bazy.ps1`](instalacja.md#usuwanie-danych); dodana osoba musi się też ponownie zalogować.
- `--files` dodane do każdego z tych poleceń dotyczy bazy plików. Domyślnie operacje na plikach trzymamy rok, bez archiwum.

W panelu, w **Administracja > Retencja i usuwanie**, widać politykę, liczbę miesięcy po okresie i dziennik, w którym każde usunięcie zostaje na stałe razem z kontem osoby. Usunięcia z archiwum mają osobną listę.
