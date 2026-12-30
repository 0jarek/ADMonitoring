# Jak to działa

Diagramy używają przykładowych nazw z [instrukcji wdrożenia](instalacja.md). W innym środowisku zmieniają się nazwy maszyn i domen, ale nie budowa.

## Całość

```mermaid
flowchart TB
    DC["Kontrolery domen i serwery<br/>wszystkie monitorowane domeny i lasy"]
    CA["Enterprise CA<br/>certyfikaty dla wszystkich lasów"]

    subgraph WEC["Serwer WEC"]
        FE[("Forwarded Events<br/>i archiwa, 30 dni")]
        AG["Agent"]
        Q[("Kolejka<br/>na dysku")]
    end

    subgraph ADMON["Serwer aplikacji"]
        ING["Odbiór"]
        PAN["Panel WWW"]
        MNT["Utrzymanie"]
        DB[("Baza główna")]
        ARC[("Archiwum")]
    end

    WS["Przeglądarka użytkownika"]

    DC -- "1. WEF" --> FE
    FE -- "2. odczyt" --> AG
    AG <--> Q
    AG -- "3. paczki eventów" --> ING
    AG -. "4. lista kont i GPO" .-> DC
    ING -- "dopisuje" --> DB
    MNT -- "retencja" --> DB
    MNT -- "przenosi miesiące" --> ARC
    PAN -- "czyta" --> DB
    PAN -- "czyta" --> ARC
    WS -- "5. HTTPS, SSO" --> PAN
    CA -.-> WEC
    CA -.-> ADMON
```

| Połączenie | Protokół | Konto i zabezpieczenie |
|---|---|---|
| 1. Serwery -> serwer WEC | WEF, HTTPS 5986 | certyfikat komputera po obu stronach |
| 2. Dziennik -> agent | odczyt lokalny, bez filtra | `FIRMA\gmsa-admagent$`, tylko odczyt dziennika |
| 3. Agent -> odbiór | HTTPS 8443 | certyfikaty obu stron; zapora wpuszcza tylko serwer WEC |
| 4. Agent -> kontrolery (opcjonalne) | LDAPS 636, StartTLS 389 albo LDAP 389 z podpisem | konto tylko do odczytu w każdej domenie: certyfikat, hasło albo gMSA agenta; wybór w panelu |
| 5. Przeglądarka -> panel | HTTPS 443 | SSO przez Kerberos albo formularz; prawa z grup AD domeny użytkowników |
| Usługi -> baza | Kerberos, bez haseł | odbiór `gmsa-admoning$`, panel `gmsa-admon$`, utrzymanie `gmsa-admonmnt$`; `gmsa-admonsch$` tylko przy aktualizacji schematu |

Pełna tabela portów, także ruch do kontrolerów i do CRL: [Wdrożenie: ruch sieciowy](instalacja.md#3-ruch-sieciowy). Konta i prawa: [Wdrożenie: konta i uprawnienia](instalacja.md#4-konta-i-uprawnienia).

- Między domenami nie ma relacji zaufania. Dlatego WEF i agent używają certyfikatów, a nie Kerberosa.
- Każda usługa ma własne konto gMSA. Baza wpuszcza je tylko przez Kerberos, bez haseł.
- Agent nie ma dostępu do bazy, rozmawia wyłącznie z usługą odbioru.

## Droga jednego eventu

```mermaid
sequenceDiagram
    autonumber
    participant DC as Kontroler domeny
    participant WEC as Serwer WEC, Forwarded Events
    participant AG as Agent
    participant Q as Kolejka na dysku
    participant ING as Odbiór
    participant DB as Baza
    participant PAN as Panel

    DC->>WEC: event, np. 4728 dodanie do grupy (WEF)
    AG->>WEC: odczyt od ostatniej pozycji
    Note over AG: tylko eventy audytowe,<br/>rozłożone na pola, z oryginalnym XML
    AG->>Q: zapis paczki i nowej pozycji
    AG->>ING: wysyłka paczki
    ING->>DB: jedna transakcja: brakujące SID z katalogu,<br/>duble odrzuca klucz (czas, komputer, dziennik, nr rekordu)
    DB-->>ING: zapisano
    ING-->>AG: potwierdzenie
    AG->>Q: usunięcie paczki
    PAN->>DB: reguły alertów co chwilę i zapytania użytkowników

    rect rgba(200, 120, 0, 0.12)
    Note over AG,ING: serwer aplikacji niedostępny
    AG->>Q: paczki czekają, także po restarcie agenta
    AG--xING: ponawianie
    Note over AG,ING: po powrocie kolejka się wysyła,<br/>bez strat i bez dubli
    end
```

Gdy dziennik WEC zostanie w międzyczasie zarchiwizowany, agent doczytuje brakujący zakres z plików archiwum. Liczbę eventów, których nie było już nigdzie, pokazuje panel w **Zbieranie danych**.

## Kto co może w bazie

```mermaid
flowchart LR
    ING["Odbiór"] -- "INSERT" --> EV[("eventy")]
    PAN["Panel"] -- "SELECT" --> EV
    PAN -- "zapis" --> PT[("role, alerty,<br/>wyszukiwania")]
    PAN -- "tylko dopisuje" --> PA[("dziennik panelu")]
    MNT["Utrzymanie"] -- "całe miesiące:<br/>do archiwum" --> EV
    PUR["Polecenie purge<br/>osoba z grupy czyszczenia"] -- "usuwa całe miesiące" --> EV
    EV -- "baza sama dopisuje wpis:<br/>konto i skrót poprzedniego" --> ML[("dziennik utrzymania")]
    X["Nikt, także właściciel"] -. "UPDATE i DELETE pojedynczych eventów<br/>oraz wpisów w dziennikach: zablokowane" .-> EV
```

## Dostęp do panelu

```mermaid
flowchart TB
    U["Użytkownik z domeny użytkowników"] --> L{"Logowanie"}
    L -- "SSO: tylko Kerberos" --> G
    L -- "formularz: limit prób" --> G
    L -- "NTLM" --> N["odmowa"]
    G{"Członek ADMonitoring<br/>lub ADMonitoring-Admins?"} -- "nie" --> N
    G -- "ADMonitoring-Admins" --> R["pełne prawa we wszystkich domenach,<br/>katalog, powiadomienia<br/>i harmonogram raportów"]
    G -- "ADMonitoring" --> P["przydziały z panelu:<br/>grupa AD + rola + domeny"]
    P --> D["najwyższa rola w każdej domenie:<br/>odczyt, audytor, operator, administrator"]
```

## Zmiana retencji i usuwanie danych

```mermaid
sequenceDiagram
    participant A as Osoba z grupy czyszczenia
    participant T as ADMonitoring.Server.exe purge
    participant DB as Baza
    participant W as Dziennik Windows

    A->>T: polecenie, powód, na własnym koncie Windows
    T->>DB: logowanie Windows; baza odrzuca konta komputerów i usług
    T->>A: lista miesięcy i liczba eventów
    A->>T: potwierdzenie: przepisuje liczbę eventów
    T->>DB: wpis o początku usuwania
    T->>W: ten sam wpis z nazwą konta
    loop każdy miesiąc, z archiwum i z bazy
        T->>DB: funkcja usuwająca cały miesiąc
        DB->>DB: w tej samej transakcji wpis: ile, dlaczego i kto
    end
```

Usługa utrzymania sama tylko archiwizuje: po 12 miesiącach przenosi miesiąc do archiwum (najpierw sprawdza, czy są tam wszystkie eventy z identycznym XML). Niczego nie usuwa na stałe. Panel pokazuje, ile miesięcy jest po okresie przechowywania.
