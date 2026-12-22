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
| Usługi -> baza | Kerberos, bez haseł | odbiór `gmsa-admoning$`, panel `gmsa-admon$`, utrzymanie `gmsa-admonmnt$` |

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
    PAN -- "składa wniosek<br/>i decyzję" --> WN[("wnioski")]
    MNT["Utrzymanie"] -- "całe miesiące:<br/>archiwum, usunięcie" --> EV
    MNT -- "dopisuje wpis<br/>ze skrótem poprzedniego" --> ML[("dziennik utrzymania")]
    MNT -- "wykonuje zatwierdzone" --> WN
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
    G -- "ADMonitoring-Admins" --> R["pełne prawa we wszystkich domenach,<br/>wnioski o retencję"]
    G -- "ADMonitoring" --> P["przydziały z panelu:<br/>grupa AD + rola + domeny"]
    P --> D["najwyższa rola w każdej domenie:<br/>odczyt, audytor, operator, administrator"]
```

## Zmiana retencji i usuwanie danych

```mermaid
sequenceDiagram
    participant A as Administrator 1
    participant B as Administrator 2
    participant PAN as Panel
    participant DB as Baza
    participant MNT as Utrzymanie
    participant AD as AD domeny użytkowników

    A->>PAN: wniosek z uzasadnieniem
    PAN->>DB: zapis wniosku, ważny 7 dni
    A-xDB: zatwierdzenie własnego wniosku: odrzucone przez bazę
    B->>PAN: zatwierdzenie
    PAN->>DB: decyzja innej osoby
    MNT->>DB: odczyt zatwierdzonych wniosków
    Note over MNT: 24 godziny na cofnięcie,<br/>wpis w dzienniku Windows
    MNT->>AD: czy obie osoby nadal są w ADMonitoring-Admins?
    alt tak
        MNT->>DB: zmiana polityki albo usunięcie miesięcy
        MNT->>DB: wpis w dzienniku utrzymania
    else nie
        MNT->>DB: wniosek kończy się błędem, nic nie zmienione
    end
```

Bez wniosku utrzymanie wykonuje tylko politykę: po 12 miesiącach przenosi miesiąc do archiwum (najpierw sprawdza, czy w archiwum są wszystkie eventy z identycznym XML), po 24 miesiącach usuwa go. Obie wartości można zmienić, także na „nigdy”.
