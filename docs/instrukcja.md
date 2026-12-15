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
| **Raporty** | gotowe zestawienia, np. kto ma uprawnienia administracyjne, konta nieaktywne, hasła bez wygasania |
| **Zbieranie danych** | czy agent, serwery i synchronizacja działają |
| **Administracja** | role, reguły alertów, synchronizacja katalogu AD, retencja, dziennik panelu |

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

## Wyszukiwanie
- Pole u góry szuka kont, SID-ów, grup, komputerów, adresów i GPO.
- W filtrach nazwa bez gwiazdki musi pasować w całości, `adm*` znajduje początek. Wielkość liter nie ma znaczenia.
- Po archiwizacji starsze eventy są w archiwum; w Zdarzeniach zaznacz „Szukaj też w archiwum”. Wykresy i zestawienia liczą tylko główną bazę.

## Role
Do panelu wpuszcza członkostwo w `ADMonitoring` albo `ADMonitoring-Admins`. Na liście w **Administracja > Dostęp** pierwszy wiersz to zawsze `ADMonitoring-Admins` z rolą Administrator, oznaczony jako „stałe”: te prawa wynikają z członkostwa w grupie AD, więc odbiera się je tylko w AD. Resztę ustawia się tam samodzielnie: wybierz dowolną grupę z domeny logowania, rolę i domeny. Przykład: „Helpdesk” jako operator w jednej domenie i czytelnik w innej to dwa wpisy.

| Rola | Może |
|---|---|
| Odczyt | przeglądać i wyszukiwać |
| Audytor | dodatkowo oryginalny XML i eksport CSV |
| Operator | dodatkowo obsługa alertów |
| Administrator | wszystko we wszystkich domenach, poza wnioskami o retencję |

Przy kilku grupach liczy się najwyższa rola w danej domenie. Członkowie `ADMonitoring-Admins` mają zawsze pełne prawa. Po instalacji grupa `ADMonitoring` ma odczyt wszystkich domen; ten wpis można odebrać.

## Retencja i usuwanie
Domyślnie po roku dane idą do archiwum, po dwóch latach są usuwane. Puste pole oznacza „nigdy”. Dane odchodzą całymi miesiącami.

Zmiana polityki i usunięcie danych wcześniej wymagają dwóch osób: jedna składa wniosek z uzasadnieniem, druga z `ADMonitoring-Admins` go zatwierdza. Wniosek wygasa po 7 dniach, a zatwierdzony wykonuje się w ciągu około minuty. **Usunięcia nie da się cofnąć.**
