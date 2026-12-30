# Wdrożenie

Dokument opisuje [elementy systemu](#1-elementy-systemu), [wymagania](#2-wymagania), [ruch sieciowy](#3-ruch-sieciowy), [konta i ich uprawnienia, z poleceniami do ich nadania](#4-konta-i-uprawnienia), [kroki instalacji](#5-kroki-instalacji), [sprawdzenie](#6-sprawdzenie), [aktualizację](#7-aktualizacja) i [diagnostykę](#8-gdy-coś-nie-działa).

Skrypty są w `deploy/`. Każdy można uruchomić ponownie: uzupełnia to, czego brakuje, i niczego nie psuje. Tam, gdzie skrypt nadaje uprawnienia, obok jest polecenie PowerShell robiące to samo ręcznie, żeby było wiadomo, co dokładnie się dzieje.

## 1. Elementy systemu

W poleceniach nazwy w nawiasach ostrych zastąp własnymi:

| Symbol | Element | Co robi |
|---|---|---|
| `<WEC>` | serwer Windows Event Collector | zbiera eventy z kontrolerów i serwerów (WEF); działa na nim **agent** |
| `<SERWER>` | serwer aplikacji | usługi **odbioru**, **panelu** i **utrzymania** oraz baza PostgreSQL |
| `<CA>` | Enterprise CA | wystawia certyfikaty serwerom (i kontu synchronizacji, jeśli loguje się certyfikatem) |
| `<DOMENA_UŻ>` | domena użytkowników panelu | z niej logują się użytkownicy, w niej są grupy dostępu; do niej należy `<SERWER>` |
| `<DOMENA_WEC>` | domena serwera WEC | może być tą samą domeną co `<DOMENA_UŻ>` albo inną |
| `<DOMENA>` | każda monitorowana domena | domeny mogą należeć do różnych lasów; relacje zaufania nie są potrzebne |

Plik `appsettings.json` w paczkach ma tylko wartości przykładowe. Ustawienia instalacji podaje się w osobnym pliku (`-Settings`, krok 5.4); przy aktualizacji zostaje on na miejscu.

## 2. Wymagania

| Co | Wymaganie |
|---|---|
| `<WEC>` | Windows Server 2022 lub 2025, działająca subskrypcja WEF do dziennika Forwarded Events, dysk na kolejkę agenta (domyślnie `D:`) |
| `<SERWER>` | Windows Server 2022 lub nowszy w `<DOMENA_UŻ>`, dysk na program, bazę i archiwum (domyślnie `D:`, ścieżki zmienia się parametrami skryptów) |
| Baza | PostgreSQL 17 lub nowszy (testowany na 18) z [paczki binarnej dla Windows](https://www.enterprisedb.com/download-postgresql-binaries), na `<SERWER>`. Alternatywa: SQL Server 2019 lub nowszy (`deploy/sqlserver-bazy.sql`) |
| `<CA>` | Enterprise CA z listą CRL dostępną po HTTP z `<WEC>`, `<SERWER>` i stacji użytkowników |
| Audyt na kontrolerach | logowania, zarządzanie kontami i grupami, zmiany w usłudze katalogowej (eventy 5136-5141) oraz SACL na katalogu. Bez SACL nie ma zmian atrybutów, GPO ani uprawnień |
| Audyt certyfikatów (opcjonalnie) | SACL na kontenerze Public Key Services (zmiany szablonów) i podkategoria „Certification Services” na serwerach CA (wydania, unieważnienia), krok 5.11 |
| DNS | `<WEC>` rozwiązuje nazwy kontrolerów monitorowanych domen (jeśli działa synchronizacja katalogu) i nazwę `<SERWER>`; stacje rozwiązują nazwę `<SERWER>` |
| Przeglądarki | Edge lub Chrome; dla logowania bez hasła (SSO) adres panelu w `AuthServerAllowlist` (krok 5.8) |
| Ludzie | administrator serwera oraz osoba przechowująca hasło do usuwania danych, najlepiej ktoś inny |

Serwery nie potrzebują instalowania .NET, paczki zawierają własny. Do budowania paczek potrzebne są .NET SDK 10 i Node.js.

## 3. Ruch sieciowy

```mermaid
flowchart LR
    SRC["Kontrolery domen<br/>i serwery źródłowe"]
    WEC["WEC<br/>agent"]
    APP["SERWER<br/>odbiór, panel, utrzymanie, baza"]
    DCM["Kontroler każdej<br/>monitorowanej domeny"]
    DCU["Kontrolery domeny<br/>użytkowników"]
    USR["Stacje użytkowników"]
    CA["CA<br/>lista CRL"]

    SRC -- "5986 WEF" --> WEC
    WEC -- "8443 HTTPS" --> APP
    WEC -. "636 lub 389, opcjonalnie" .-> DCM
    USR -- "443 HTTPS" --> APP
    APP -. "SMTP, HTTPS lub syslog, opcjonalnie" .-> OUT["Poczta, Teams, Slack,<br/>SIEM"]
    APP -- "389 LDAP, 88 Kerberos" --> DCU
    SRC -- "80 CRL" --> CA
    WEC -- "80 CRL" --> CA
    APP -- "80 CRL" --> CA
    USR -- "80 CRL" --> CA
```

### Ruch aplikacji
Te połączenia trzeba dopuścić na zaporach między sieciami. Instalator sam otwiera w zaporze Windows na `<SERWER>` port 443 dla wszystkich i 8443 tylko dla adresu `<WEC>`.

| Skąd | Dokąd | Port | Protokół | Po co | Wymagane? |
|---|---|---|---|---|---|
| kontrolery i serwery źródłowe | `<WEC>` | TCP 5986 | WinRM HTTPS (WEF) | przesyłanie eventów | tak |
| `<WEC>` (agent) | `<SERWER>` | TCP 8443 | HTTPS z certyfikatami obu stron | paczki eventów, stan agenta, konfiguracja synchronizacji | tak |
| stacje użytkowników | `<SERWER>` | TCP 443 | HTTPS | panel WWW | tak |
| `<SERWER>` (panel, utrzymanie) | kontrolery `<DOMENA_UŻ>` | TCP 389, TCP/UDP 88 | LDAP podpisany i szyfrowany przez Kerberos; Kerberos | członkostwo w grupach przy logowaniu i co 2 minuty, sprawdzanie hasła z formularza, sprawdzanie administratorów przed usunięciem danych | tak |
| `<WEC>` (agent) | wskazany kontroler każdej `<DOMENA>` | TCP 636 (LDAPS) albo TCP 389 (StartTLS lub LDAP z podpisem) | LDAP | synchronizacja katalogu, domyślnie co godzinę | **nie**, [zob. niżej](#synchronizacja-katalogu-jest-opcjonalna) |
| `<WEC>` (agent) | kontrolery `<DOMENA>` | TCP/UDP 88 | Kerberos | tylko przy logowaniu synchronizacji hasłem albo kontem usługi agenta | jw. |
| `<SERWER>` (panel) | serwer poczty, webhook albo SIEM | port z ustawień kanału, zwykle TCP 587 lub 25, TCP 443, TCP 6514 (syslog TLS) albo TCP/UDP 514 | SMTP, HTTPS, syslog | powiadomienia o alertach | **nie** |
| `<WEC>`, `<SERWER>`, kontrolery, stacje | `<CA>` | TCP 80 | HTTP | lista CRL (adres CDP z certyfikatu) przy sprawdzaniu certyfikatów | tak |

### LDAPS, StartTLS czy LDAP z podpisem
Sposób połączenia z kontrolerem wybiera się w panelu, osobno dla każdej domeny (**Administracja > Katalog AD**):

| Połączenie | Port | Szyfrowanie | Wymaga od kontrolera | Logowanie |
|---|---|---|---|---|
| **LDAPS** (domyślne) | 636 | TLS od pierwszego pakietu | certyfikatu Server Authentication z nazwą kontrolera, zaufanego przez `<WEC>` | certyfikat, hasło lub konto usługi |
| **StartTLS** | 389 | TLS włączany na początku sesji; ta sama ochrona co LDAPS | jw. | certyfikat, hasło lub konto usługi |
| **LDAP + podpis** | 389 | podpis i szyfrowanie Kerberos/NTLM (SASL) | nic, poza zwykłym LDAP | hasło lub konto usługi; certyfikatem się nie da |

LDAPS i StartTLS dają tę samą ochronę. Zwykle wybiera się LDAPS, bo jest łatwiejszy do opisania w regułach zapory i nie wymaga otwierania 389. StartTLS przydaje się tam, gdzie 636 jest zamknięty, a LDAP z podpisem tam, gdzie kontroler nie ma certyfikatu.

Połączenie panelu z kontrolerami domeny użytkowników zawsze idzie przez 389 z podpisem i szyfrowaniem Kerberos, na koncie gMSA. Nie wymaga certyfikatu kontrolera ani dodatkowej konfiguracji.

Czy kontroler przyjmuje LDAPS:
```powershell
Test-NetConnection <kontroler> -Port 636
# certyfikat, który kontroler przedstawia (powinien mieć jego nazwę DNS i zaufanego wystawcę):
$t = New-Object Net.Sockets.TcpClient('<kontroler>', 636); $s = New-Object Net.Security.SslStream($t.GetStream(), $false, { $true })
$s.AuthenticateAsClient('<kontroler>'); $s.RemoteCertificate | Format-List Subject, Issuer, NotAfter; $t.Close()
```
Kontroler dostaje taki certyfikat automatycznie z szablonu **Kerberos Authentication** (lub **Domain Controller Authentication**), gdy w lesie jest Enterprise CA. Bez CA w danym lesie certyfikat trzeba wystawić ręcznie albo wybrać **LDAP + podpis**.

### Synchronizacja katalogu jest opcjonalna
Synchronizację wyłącza się w panelu jednym polem albo pomija w ogóle (wtedy agent nie łączy się z żadnym kontrolerem). Eventy są dalej zbierane, przeszukiwane i dają alerty. Bez niej nie działa:
- strona **Konta i grupy** i raporty kont (nieaktywne, hasło bez wygasania, podatne na Kerberoasting i inne),
- wyszukiwanie grup przy nadawaniu ról w panelu (grupy zsynchronizowane wcześniej zostają),
- nazwy GPO zamiast GUID-ów i nazwy kont, które w evencie występują tylko jako SID,
- lista kontrolerów domeny, z której korzystają reguły „Nowa usługa na kontrolerze domeny”, „Zadanie harmonogramu na kontrolerze domeny” i „Serwer przestał przesyłać eventy” (bez niej te reguły milczą).

Dane zsynchronizowane wcześniej zostają w bazie.

### Ruch zwykłego członka domeny
`<WEC>` i `<SERWER>` potrzebują tego, czego każdy serwer w domenie: DNS (53), Kerberos (88), LDAP (389), SMB (445, zasady grupy) i RPC (135 i porty dynamiczne) do kontrolerów **własnej** domeny. Tą drogą pobierają też hasła kont gMSA.

### Czego nie ma
- **Baza nie jest dostępna z sieci.** PostgreSQL przyjmuje tylko połączenia z tego samego serwera (`samehost` w `pg_hba.conf`), a port 5432 nie ma reguły w zaporze. Przy SQL Serverze na innym serwerze dochodzi TCP 1433 z `<SERWER>` do SQL Servera.
- **Agent nie łączy się z bazą**, tylko z usługą odbioru.
- **Nie są potrzebne relacje zaufania** między domenami ani ruch Kerberos między lasami.
- **Nie ma połączeń do internetu.**

### Ruch tylko przy instalacji
| Skąd | Dokąd | Po co |
|---|---|---|
| maszyna administratora | `<CA>`, RPC 135 i porty dynamiczne | `certreq -submit`, wystawienie certyfikatów |

## 4. Konta i uprawnienia

Zasady: każda usługa ma własne konto, żadne nie jest administratorem serwera ani domeny, a w plikach konfiguracji nie ma haseł. Konta usług to gMSA: hasło zmienia AD, a pobrać je może tylko wskazany komputer.

### 4.1 Konto agenta: `<DOMENA_WEC>\gmsa-admagent$`
Usługa `ADMonitoringAgent` na `<WEC>`.

| Uprawnienie | Po co | Jak nadać (robi to `install-agent.ps1`) |
|---|---|---|
| pobranie hasła gMSA przez komputer `<WEC>` | uruchomienie usługi | `New-ADServiceAccount gmsa-admagent -DNSHostName gmsa-admagent.<DOMENA_WEC> -PrincipalsAllowedToRetrieveManagedPassword (Get-ADComputer <WEC>) -KerberosEncryptionType AES128,AES256` |
| logowanie jako usługa | uruchomienie usługi | GPO lub lokalnie: **Log on as a service**; skrypt nadaje je przez LSA |
| członek lokalnej grupy **Event Log Readers** | odczyt dziennika Forwarded Events | `Add-LocalGroupMember -SID S-1-5-32-573 -Member '<DOMENA_WEC>\gmsa-admagent$'` |
| odczyt archiwów dziennika | odczyt eventów sprzed rotacji | `icacls D:\WEC /grant '<DOMENA_WEC>\gmsa-admagent$:(OI)(CI)RX'` |
| zapis tylko do katalogu kolejki | kolejka na czas niedostępności serwera | `icacls D:\ADMonitoring\agent-data /inheritance:r /grant 'Administrators:(OI)(CI)F' 'SYSTEM:(OI)(CI)F' '<DOMENA_WEC>\gmsa-admagent$:(OI)(CI)M'` |
| odczyt klucza prywatnego certyfikatu `<WEC>` | logowanie do usługi odbioru (TLS) i odszyfrowanie hasła synchronizacji | `icacls <plik klucza> /grant '<DOMENA_WEC>\gmsa-admagent$:R'` (plik w `C:\ProgramData\Microsoft\Crypto\Keys`; skrypt znajduje go sam) |
| odczyt klucza certyfikatu `CN=ADMonitoring-Sync` | tylko przy synchronizacji certyfikatem | jw. |

W bazie i w AD: brak uprawnień.

### 4.2 Konta serwera aplikacji
Wszystkie w `<DOMENA_UŻ>`, hasło pobiera tylko komputer `<SERWER>`.

| Konto | Usługa | Uprawnienia w Windows | Uprawnienia w bazie | Uprawnienia w AD |
|---|---|---|---|---|
| `gmsa-admoning$` | `ADMonitoringIngest` (odbiór) | logowanie jako usługa; odczyt programu; odczyt klucza certyfikatu `<SERWER>` | rola `admon_ingest`: **tylko dopisuje** eventy; zapisuje stan agenta i kopię katalogu; z ustawień panelu widzi tylko konfigurację synchronizacji. Nie czyta eventów, nie zmienia ich i nie usuwa | brak |
| `gmsa-admon$` | `ADMonitoringPanel` (panel) | logowanie jako usługa; odczyt programu; zapis do `D:\ADMonitoring\panel-data` (klucze sesji); odczyt klucza certyfikatu | rola `admon_panel`: **tylko czyta** eventy i archiwum; zapisuje tabele panelu (role, alerty, notatki, ustawienia, zapisane wyszukiwania, dziennik panelu) | odczyt jak zwykły użytkownik; SPN `HTTP/<SERWER>` dla SSO |
| `gmsa-admonmnt$` | `ADMonitoringMaintenance` (utrzymanie) | logowanie jako usługa; odczyt programu | rola `admon_maintenance`: zakłada partycje i przenosi do archiwum miesiące, którym minął termin. Nie zmienia schematu, polityki ani dziennika | odczyt jak zwykły użytkownik |
| `gmsa-admonsch$` | `ADMonitoringSchema`, uruchamiana tylko przez instalator | logowanie jako usługa; odczyt programu | rola `admon_owner`: właściciel baz, zakłada i aktualizuje schemat | odczyt jak zwykły użytkownik |
| `gmsa-admondb$` | `ADMonitoringDB` (PostgreSQL) | logowanie jako usługa; zapis tylko do katalogu danych bazy | uruchamia serwer bazy | SPN `POSTGRES/<SERWER>` dla logowania usług do bazy |

Ręcznie, na kontrolerze `<DOMENA_UŻ>` (to samo robi `ad-gmsa.ps1`):
```powershell
$pc = Get-ADComputer <SERWER-krótka-nazwa>
foreach ($n in 'gmsa-admon', 'gmsa-admoning', 'gmsa-admonmnt', 'gmsa-admonsch', 'gmsa-admondb') {
    New-ADServiceAccount $n -DNSHostName "$n.<DOMENA_UŻ>" -PrincipalsAllowedToRetrieveManagedPassword $pc -KerberosEncryptionType AES128, AES256
}
setspn -S HTTP/<SERWER> <NB>\gmsa-admon$
setspn -S HTTP/<SERWER-krótka-nazwa> <NB>\gmsa-admon$
setspn -S POSTGRES/<SERWER> <NB>\gmsa-admondb$
# na <SERWER>: czy komputer może użyć kont
Test-ADServiceAccount gmsa-admon
```
(`<NB>` to nazwa NetBIOS `<DOMENA_UŻ>`.) Jeśli domena nie ma klucza KDS: `Add-KdsRootKey -EffectiveImmediately`, a konta zakłada się po 10 godzinach, gdy klucz się zreplikuje.

Role bazy zakłada `install-postgres.ps1`. Usługi logują się do bazy tylko przez Kerberos (SSPI) i tylko z `<SERWER>`. Rola `admon_purge` służy wyłącznie do ręcznego usuwania danych; logują się na nią osoby z grupy `ADMonitoring-Czyszczenie`, na własnych kontach. Superużytkownik `postgres` nie ma wpisu w `pg_hba.conf`, więc nikt się na niego nie zaloguje. Przy SQL Serverze role i prawa są takie same (`sqlserver-bazy.sql`). Prawa wymusza baza, nie aplikacja; sprawdzają to testy na obu silnikach.

### 4.3 Konto synchronizacji katalogu (opcjonalne)
Potrzebne tylko wtedy, gdy synchronizacja jest włączona. Sposób logowania wybiera się w panelu, osobno dla każdej domeny:

| Sposób | Konto | Kiedy | Co trzeba przygotować |
|---|---|---|---|
| **Certyfikat** | zwykłe konto w `<DOMENA>`, np. `svc-admonitor` | domeny bez zaufania; bez żadnego hasła | konto, certyfikat `CN=ADMonitoring-Sync` na `<WEC>`, przypisanie certyfikatu do konta, `<CA>` w NTAuth lasu tej domeny |
| **Login i hasło** | zwykłe konto w `<DOMENA>` | domeny bez zaufania, gdy certyfikat nie wchodzi w grę | konto z hasłem; hasło wpisuje się w panelu |
| **Konto usługi agenta** | `<DOMENA_WEC>\gmsa-admagent$` | domeny, które ufają `<DOMENA_WEC>` (ten sam las albo relacja zaufania) | nic; przy zaufaniu z uwierzytelnianiem selektywnym: prawo **Allowed to authenticate** na kontrolerze |

**Jakie prawa:** żadnych poza członkostwem w Domain Users. Konto tylko czyta katalog, a domyślnie każdy uwierzytelniony użytkownik może czytać potrzebne atrybuty. Nie dodawaj go do żadnej grupy.

Konto logujące się **certyfikatem** (to samo robi `ad-konto-odczytu.ps1`):
```powershell
# na kontrolerze <DOMENA>; numer seryjny certyfikatu ADMonitoring-Sync zapisany od końca, po dwa znaki
New-ADUser svc-admonitor -Enabled $true -AccountPassword (Read-Host -AsSecureString 'dowolne hasło, zaraz zostanie zastąpione') -KerberosEncryptionType AES128, AES256
Set-ADUser svc-admonitor -SmartcardLogonRequired $true -AccountNotDelegated $true -CannotChangePassword $true `
    -Replace @{ altSecurityIdentities = 'X509:<I><DN wystawcy><SR><numer seryjny od końca>' }
# raz na las, na kontrolerze domeny głównej, jako Enterprise Admin: CA trafia do NTAuth
certutil -dspublish -f <CA>.crt NTAuthCA
```
`SmartcardLogonRequired` zastępuje hasło losowym, którego nikt nie zna, więc konto loguje się wyłącznie certyfikatem. Ryzyko związane z NTAuth opisuje [bezpieczeństwo](bezpieczenstwo.md#ca-ma-władzę-nad-wszystkimi-lasami).

Konto logujące się **hasłem**:
```powershell
New-ADUser svc-admonitor -Enabled $true -AccountPassword (Read-Host -AsSecureString 'hasło') -KerberosEncryptionType AES128, AES256
Set-ADUser svc-admonitor -AccountNotDelegated $true -LogonWorkstations '<WEC-krótka-nazwa>'   # loguje się tylko z serwera WEC
```
Hasło wpisane w panelu jest szyfrowane kluczem publicznym certyfikatu `<WEC>`. W bazie leży tylko szyfrogram, do przeglądarki hasło nie wraca, a odszyfrować je może tylko agent. Po wymianie certyfikatu `<WEC>` panel pokaże, że hasło trzeba wpisać ponownie. Hasło zmieniaj w AD i w panelu jednocześnie i pamiętaj o jego wygasaniu.

Konto usługi agenta nie wymaga przygotowania. Działa tylko tam, gdzie kontroler przyjmie bilet Kerberos z `<DOMENA_WEC>`.

### 4.4 Certyfikaty
| Certyfikat | Gdzie | Szablon | Kto czyta klucz |
|---|---|---|---|
| `<SERWER>` | `<SERWER>` | `ADMonitoringKomputer` | odbiór i panel |
| `<WEC>` | `<WEC>` | `ADMonitoringKomputer` | agent |
| `CN=ADMonitoring-Sync` | `<WEC>` | `ADMonitoringSync` | agent; tylko przy synchronizacji certyfikatem |

Klucze powstają na danej maszynie, nie da się ich wyeksportować i nigdy jej nie opuszczają. Szablony zakłada `ca-szablony.ps1`, a wystawiać z nich mogą tylko Domain Admins i Enterprise Admins lasu z CA. Certyfikaty WEF (źródła i WEC) są częścią konfiguracji WEF, nie ADMonitoring.

### 4.5 Grupy dostępu do panelu
Trzy grupy globalne w `<DOMENA_UŻ>` (to samo robi `ad-grupy.ps1`):
```powershell
New-ADGroup ADMonitoring        -GroupScope Global -GroupCategory Security -Description 'ADMonitoring: wejście do panelu'
New-ADGroup ADMonitoring-Admins -GroupScope Global -GroupCategory Security -Description 'ADMonitoring: pełna administracja panelem'
New-ADGroup ADMonitoring-Czyszczenie -GroupScope Global -GroupCategory Security -Description 'ADMonitoring: usuwanie danych po okresie przechowywania'
Add-ADGroupMember ADMonitoring-Admins -Members <osoba1>, <osoba2>
```

| Grupa | Co daje |
|---|---|
| `ADMonitoring` | wejście do panelu. Po instalacji ma rolę Odczyt we wszystkich domenach; przydział można zmienić lub odebrać |
| `ADMonitoring-Admins` | wejście i zawsze pełne prawa we wszystkich domenach. Tylko jej członkowie zmieniają synchronizację katalogu, powiadomienia i harmonogram raportów. Odebrać te prawa można tylko w AD |
| `ADMonitoring-Czyszczenie` | usuwanie danych i zmiana polityki przechowywania poleceniem `purge` na serwerze. Nie daje wejścia do panelu. Domyślnie pusta, zob. [Usuwanie danych](#usuwanie-danych) |

Dalsze prawa nadaje się w panelu (**Administracja > Dostęp**) dowolnej grupie z `<DOMENA_UŻ>`, osobno dla każdej domeny:

| Rola | Może |
|---|---|
| Odczyt | przeglądać i wyszukiwać |
| Audytor | dodatkowo oryginalny XML eventu i eksport CSV |
| Operator | dodatkowo obsługa alertów |
| Administrator | wszystko we wszystkich domenach, poza zmianą synchronizacji katalogu, powiadomień i harmonogramu raportów |

### 4.6 Uprawnienia potrzebne do instalacji
| Kto | Gdzie | Do czego |
|---|---|---|
| Domain Admin `<DOMENA_UŻ>` | jej kontroler | konta gMSA serwera aplikacji, SPN, grupy dostępu |
| Domain Admin `<DOMENA_WEC>` | jej kontroler | konto gMSA agenta |
| Domain Admin każdej `<DOMENA>` | jej kontroler | konto synchronizacji (tylko przy logowaniu certyfikatem lub hasłem) |
| Enterprise Admin lasu z CA | kontroler lub CA | jednorazowo szablony certyfikatów |
| Domain Admin lasu z CA | maszyna z dostępem do CA | wystawienie certyfikatów z wniosków |
| Enterprise Admin każdego innego lasu | kontroler domeny głównej lasu | CA w NTAuth (tylko przy synchronizacji certyfikatem) |
| lokalny administrator | `<SERWER>`, `<WEC>` | instalacja bazy, usług i agenta |

Po instalacji żadne z tych uprawnień nie jest potrzebne do działania.

## 5. Kroki instalacji

### 5.1 Konta usług i grupy
Na kontrolerze `<DOMENA_UŻ>`:
```powershell
.\ad-gmsa.ps1 -Name gmsa-admon    -Computer <SERWER-krótka-nazwa> -Spn HTTP/<SERWER>,HTTP/<SERWER-krótka-nazwa>
.\ad-gmsa.ps1 -Name gmsa-admoning -Computer <SERWER-krótka-nazwa>
.\ad-gmsa.ps1 -Name gmsa-admonmnt -Computer <SERWER-krótka-nazwa>
.\ad-gmsa.ps1 -Name gmsa-admonsch -Computer <SERWER-krótka-nazwa>
.\ad-gmsa.ps1 -Name gmsa-admondb  -Computer <SERWER-krótka-nazwa> -Spn POSTGRES/<SERWER>
.\ad-grupy.ps1
```
Na kontrolerze `<DOMENA_WEC>`:
```powershell
.\ad-gmsa.ps1 -Name gmsa-admagent -Computer <WEC-krótka-nazwa>
```
Jeśli domena nie miała klucza KDS, skrypt go utworzy i poprosi o powrót po 10 godzinach.

### 5.2 Certyfikaty
W lesie z CA, jako Enterprise Admin, jednorazowo:
```powershell
.\ca-szablony.ps1 -CaConfig '<serwer CA>\<nazwa CA>'
```
Certyfikaty z [tabeli](#44-certyfikaty) wystawia się według nagłówka `cert-wniosek.ps1`: wniosek powstaje na maszynie docelowej, administrator lasu z CA go wystawia, a maszyna przyjmuje certyfikat. Przy synchronizacji certyfikatem, w każdym innym lesie, jako Enterprise Admin:
```powershell
.\ad-zaufanie-ca.ps1 -CaCert <CA>.crt
```

### 5.3 Konto synchronizacji (opcjonalnie)
Według [4.3](#43-konto-synchronizacji-katalogu-opcjonalne), w każdej domenie, która ma logować się certyfikatem lub hasłem. Dla certyfikatu:
```powershell
.\ad-konto-odczytu.ps1 -Issuer '<DN wystawcy certyfikatu>' -Serial <numer seryjny ADMonitoring-Sync>
```

### 5.4 Ustawienia i paczki
`deploy/publish.sh` tworzy `publish/server.zip` i `publish/agent.zip`. Ustawienia instalacji zapisz w dwóch plikach i przekaż instalatorom przez `-Settings`. Instalatory skopiują je jako `appsettings.Production.json`, a kolejne aktualizacje ich nie ruszą.

`server.json`:
```json
{
  "Storage": {
    "ConnectionString": "Host=<SERWER>;Database=admonitoring;Kerberos Service Name=POSTGRES",
    "ArchiveConnectionString": "Host=<SERWER>;Database=admonitoring_archive;Kerberos Service Name=POSTGRES"
  },
  "Access": { "Domain": "<DOMENA_UŻ>", "NetBios": "<NB>" },
  "Ingest": { "CaThumbprint": "<odcisk certyfikatu CA>", "AllowedAgents": [ "<WEC>" ] },
  "Maintenance": { "InitialArchiveAfterMonths": 12, "InitialDeleteAfterMonths": 24 }
}
```
`agent.json`:
```json
{ "Agent": { "ServerUrl": "https://<SERWER>:8443/", "Filter": { "Domains": [ "<DOMENA>", "<DOMENA>" ] } } }
```
`Filter.Domains` ogranicza zbierane eventy do wymienionych domen; pusta lista oznacza wszystkie. Synchronizacji katalogu nie ustawia się tutaj, tylko w panelu (krok 5.9).

### 5.5 Baza
**PostgreSQL** na `<SERWER>`. Najpierw zainstaluj [Visual C++ Runtime x64](https://aka.ms/vs/17/release/vc_redist.x64.exe): czysty Windows Server go nie ma, a bez niego baza się nie uruchomi.
```powershell
.\install-postgres.ps1 -Zip pg.zip -DbAccount '<NB>\gmsa-admondb$' -IngestAccount '<NB>\gmsa-admoning$' -PanelAccount '<NB>\gmsa-admon$' -MaintenanceAccount '<NB>\gmsa-admonmnt$' -SchemaAccount '<NB>\gmsa-admonsch$'
```
Baza nie ma żadnego hasła. Wchodzą do niej tylko trzy konta usług, przez Kerberos i tylko z tego serwera.

**SQL Server** 2019 lub nowszy, sprawdzony na 2022 (Server 2025, konta gMSA):
1. `sqlserver-bazy.sql`: zakłada bazy i konta, parametry są w nagłówku.
2. Serwer SQL musi mieć certyfikat z CA, któremu ufa `<SERWER>`, z nazwą FQDN serwera SQL. Na serwerze SQL: `.\sqlserver-certyfikat.ps1` (dla instancji nazwanej `-Instance NAZWA`). Skrypt podpina certyfikat i **uruchamia SQL Server ponownie**. Bez tego usługi zgłaszają „certificate chain was issued by an authority that is not trusted”.
3. W `server.json` ustaw `Provider` i oba połączenia, wzór jest w nagłówku `sqlserver-bazy.sql`. Nie dodawaj `TrustServerCertificate`: wyłącza sprawdzanie, z kim usługa się łączy.

Express wystarcza tylko do prób: baza ma w nim limit 10 GB.

### 5.6 Serwer aplikacji
Na `<SERWER>`:
```powershell
.\install-server.ps1 -Zip server.zip -Settings server.json -IngestAccount '<NB>\gmsa-admoning$' -PanelAccount '<NB>\gmsa-admon$' -MaintenanceAccount '<NB>\gmsa-admonmnt$' -SchemaAccount '<NB>\gmsa-admonsch$' -AgentIp <adres WEC>
```
Skrypt instaluje trzy usługi, nadaje uprawnienia z [4.2](#42-konta-serwera-aplikacji) i otwiera w zaporze 443 dla wszystkich oraz 8443 tylko dla `-AgentIp`.

### Usuwanie danych
Dane może usuwać tylko osoba z grupy AD `ADMonitoring-Czyszczenie`. Pusta grupa oznacza, że nikt; reszta działa normalnie. PostgreSQL nie zna grup AD, dlatego po każdej zmianie jej składu uruchom na `<SERWER>`:
```powershell
.\konta-bazy.ps1 -SchemaAccount '<NB>\gmsa-admonsch$'
```
Skrypt wypisze, kto ma to prawo. Osoba usunięta z grupy traci je w poleceniu `purge` po ponownym zalogowaniu, a w samej bazie dopiero po tym skrypcie. Grupa i osoby muszą być w tej samej domenie. Inną nazwę grupy podaj w `-PurgeGroup` i w `Access:PurgeGroup`. Na SQL Serverze skrypt nie jest potrzebny: prawo ma cała grupa. Użycie: [Instrukcja: retencja i usuwanie](instrukcja.md#retencja-i-usuwanie).

### 5.7 Agent
Na `<WEC>`:
```powershell
.\install-agent.ps1 -Zip agent.zip -Settings agent.json -Account '<NB_WEC>\gmsa-admagent$'
```
(`<NB_WEC>` to nazwa NetBIOS `<DOMENA_WEC>`.) Agent zaczyna od najstarszych dostępnych eventów, razem z archiwami dziennika.

### 5.8 Przeglądarki (SSO)
GPO dla użytkowników panelu: w Edge i Chrome `AuthServerAllowlist` = `<SERWER>`. Stacja musi ufać CA. Bez tego ustawienia zostaje formularz logowania.

### 5.9 Synchronizacja katalogu w panelu (opcjonalnie)
**Administracja > Katalog AD**, jako członek `ADMonitoring-Admins`. Dla każdej domeny podaj kontroler, sposób połączenia i sposób logowania, a potem zapisz. Agent pobiera ustawienia przy każdym przebiegu. Gdy synchronizacja jest wyłączona, co 5 minut sprawdza, czy ktoś ją włączył. Kolumna „Ostatnio” pokazuje ostatnią synchronizację każdej domeny.

### 5.10 Treść GPO (opcjonalnie)
Bez tego kroku widać, kto i kiedy zmienił zasadę, ale nie widać, co. Zdarzenia AD nie obejmują plików SYSVOL.

1. Zaktualizuj najpierw serwer i agenta: starszy agent pomija te zdarzenia.
2. Na `<WEC>` załóż **osobną** subskrypcję dla kontrolerów z zapytaniem `<Select Path="ADMonitoring-GPO">*</Select>` i dziennikiem docelowym Forwarded Events. W tej samej subskrypcji co Security brak dziennika na jednym kontrolerze utrudniłby diagnozę.
3. Na każdym kontrolerze domeny, jako administrator domeny:
```powershell
.\gpo-tresc.ps1 -Install        # -Uninstall usuwa
```
Skrypt zakłada dziennik `ADMonitoring-GPO` i zadanie, które co 5 minut działa jako SYSTEM. Pracuje tylko kontroler z rolą PDC, a pozostałe czekają na przejęcie roli. Skrypt czyta SYSVOL i AD, niczego nie zmienia i nie otwiera żadnego połączenia. Pierwszy przebieg zapisuje wszystkie zasady jako punkt odniesienia; zmiana pojawia się w panelu po 5-10 minutach, bo skrypt czeka, aż pliki przestaną się zmieniać.

### 5.11 Certyfikaty AD CS (opcjonalnie)
Trzy niezależne części. **Żadna nie daje kontom ADMonitoring dostępu do serwera CA ani nowych praw w AD.**

| Co widać | Czego wymaga | Kto to ustawia |
|---|---|---|
| Szablony, kto może z nich korzystać, słabości (ESC1-5, 9, 13, 15) | synchronizacji katalogu; te dane czyta każde konto domeny | nic do zrobienia |
| Kto i kiedy zmienił lub opublikował szablon | SACL w partycji Configuration | raz na las, Enterprise Admin |
| Wydane, odrzucone i unieważnione certyfikaty, zmiany ustawień CA | audytu na serwerze CA i dodania go do WEF | raz na każdy serwer CA, jego administrator |

Zaktualizuj najpierw serwer i agenta: starszy agent pomija te zdarzenia. Subskrypcja z całym dziennikiem Security nie wymaga zmian; jeśli filtruje po numerach, dopisz 4868, 4870-4900.

**Zmiany szablonów**, raz na las, na kontrolerze domeny głównej jako Enterprise Admin:
```powershell
Import-Module ActiveDirectory
$dn = "AD:CN=Public Key Services,CN=Services,$((Get-ADRootDSE).configurationNamingContext)"
$acl = Get-Acl $dn -Audit
$acl.AddAuditRule((New-Object DirectoryServices.ActiveDirectoryAuditRule -ArgumentList @(
    [Security.Principal.IdentityReference][Security.Principal.SecurityIdentifier]'S-1-1-0',
    [DirectoryServices.ActiveDirectoryRights]'WriteProperty,CreateChild,DeleteChild,Delete,DeleteTree,WriteDacl,WriteOwner',
    [Security.AccessControl.AuditFlags]'Success', [DirectoryServices.ActiveDirectorySecurityInheritance]'All')))
Set-Acl $dn $acl
```

**Zdarzenia CA**, na każdym serwerze CA:
1. W GPO dla serwera CA: **Advanced Audit Policy > Object Access > Audit Certification Services**: Success i Failure. Ustawienie samym `auditpol` cofnie najbliższe odświeżenie GPO.
2. Zakres audytu urzędu (restart usługi trwa kilka sekund):
```powershell
certutil -setreg CA\AuditFilter 127; Restart-Service CertSvc
```
3. Dodaj serwer do subskrypcji WEF tak jak kontrolery: `NETWORK SERVICE` w lokalnej grupie Event Log Readers i adres WEC w GPO.

Na stronie **Certyfikaty** przy urzędzie pojawi się „Ostatnie zdarzenie”. Przy starcie i zatrzymaniu usługi CA z tym audytem Windows liczy skrót całej bazy; przy bardzo dużej bazie urzędu może to potrwać (wtedy `AuditFilter` 126 pomija start i stop).

### 5.12 Powiadomienia (opcjonalnie)
**Administracja > Powiadomienia**, jako członek `ADMonitoring-Admins`; opis w [instrukcji](instrukcja.md#powiadomienia). Odnośniki w wiadomościach prowadzą pod `https://<nazwa komputera>`. Jeśli panel ma inny adres, dopisz go do `server.json` jako `"Panel": { "PublicUrl": "https://<adres>" }` i uruchom usługę panelu ponownie.

### 5.13 Serwery plików (opcjonalnie)
Kto utworzył, zmienił, usunął lub odczytał plik na serwerach Windows. **Na serwerach plików nic nie instalujemy**: wystarczają audyt Windows i WEF. Operacje mają osobny dziennik i usługę na `<WEC>` oraz osobną bazę, więc nie spowalniają zbierania z AD.

1. **Serwer i agent** w tej samej wersji co skrypty ([aktualizacja](#7-aktualizacja)).
2. **Baza**, na `<SERWER>`. Nowa instalacja PostgreSQL już ją ma, ale do `server.json` trzeba dopisać `Storage:FilesConnectionString`: to samo połączenie co `ConnectionString`, z `Database=admonitoring_files`. W istniejącej instalacji oba kroki robi skrypt; baza i usługi stoją około minuty:
```powershell
.\baza-plikow.ps1
```
   Na SQL Serverze uruchom ponownie `sqlserver-bazy.sql`, dopisz ustawienie, uruchom usługę `ADMonitoringSchema`, a gdy się zatrzyma, uruchom ponownie trzy usługi serwera.

3. **Audyt**, raz, na kontrolerze domeny. `-Ou` to jednostka z serwerami plików, bez kontrolerów. Dziennik Security na tych serwerach urośnie do 1 GB (`-LogMB`):
```powershell
.\pliki-gpo.ps1 -Ou 'OU=Serwery plikow,DC=firma,DC=pl'
```
4. **Foldery**, na serwerze plików jako jego administrator. Obejmij foldery z danymi, nie całe dyski. Odczyty włączaj tylko tam, gdzie są potrzebne:
```powershell
.\pliki-sacl.ps1 -Path 'D:\Dane'                  # utworzenie, zmiana, usunięcie, uprawnienia
.\pliki-sacl.ps1 -Path 'D:\Dane\Kadry' -Read      # dodatkowo odczyty
```
   `-Show` pokazuje, `-Remove` zdejmuje. Uprawnienia użytkowników się nie zmieniają. Na dużym drzewie Windows przepisuje wpisy na każdym pliku, więc zrób to poza godzinami pracy.

5. **WEF**: serwer plików podłącz do `<WEC>` tak jak kontrolery (adres WEC w GPO, `NETWORK SERVICE` w Event Log Readers). Na `<WEC>`:
```powershell
.\pliki-wec.ps1 -Group '<NB>\Serwery-Plikow'                                 # Kerberos
.\pliki-wec.ps1 -Subjects 'FS01.firma.pl,FS02.firma.pl' -CaThumb <odcisk CA>  # HTTPS, bez zaufania
.\install-agent-pliki.ps1 -Zip agent.zip -Settings agent.json -Account '<NB_WEC>\gmsa-admagent$'
```
   Dziennik i jego archiwa z 7 dni leżą w `D:\WEC-Pliki`. Jeśli serwery plików wysyłają już cały dziennik Security do Forwarded Events inną subskrypcją, wyklucz je z niej: inaczej te same zdarzenia obciążą też zbieranie z AD.

6. **Sprawdzenie**: załóż i usuń plik w objętym folderze. Do minuty powinien być na stronie **Pliki**, a w **Zbieraniu danych** pojawi się karta „Serwery plików”.
7. Wskaż ważne foldery: **Pliki > Foldery pod nadzorem** ([instrukcja](instrukcja.md#pliki)).

Kopia zapasowa i antywirus czytają wszystko. Ich odczyty pomija ustawienie w `D:\ADMonitoring\agent-pliki\appsettings.Production.json`: `"Agent": { "Files": { "IgnoreReadsBy": [ "FIRMA\\svc-backup" ] } }`; zmiany tych kont zapisujemy zawsze. `IgnorePaths` pomija całe foldery.

## 6. Sprawdzenie
1. Panel otwiera się pod `https://<SERWER>`, a „Zaloguj kontem Windows” wpuszcza członka grupy.
2. **Zbieranie danych**: agent „działa”, kolejka 0, brakujących 0.
3. Załóż testowe konto w AD; po chwili powinno być w **Zdarzeniach**.
4. Przy synchronizacji: w **Administracja > Katalog AD** każda domena ma świeżą datę i liczbę obiektów.

## 7. Aktualizacja
`publish.sh`, potem ponownie `install-server.ps1` i `install-agent.ps1` z tymi samymi parametrami (`-Settings` można pominąć, plik zostaje). Schemat bazy aktualizuje `install-server.ps1`; w tym czasie agent trzyma eventy u siebie i nic nie ginie.

**Z 1.5 do 1.6:** dane po okresie retencji nie usuwają się już same, a w panelu nie ma wniosków o usunięcie. Kto może usuwać, opisuje [Usuwanie danych](#usuwanie-danych). Wpis `FourEyes` w ustawieniach nic już nie robi, można go skasować.

**Do 1.13:** zmieniają się konta w bazie, więc przed aktualizacją serwera są dwa jednorazowe kroki. Agentów nie trzeba aktualizować.
1. Na kontrolerze `<DOMENA_UŻ>`: `ad-gmsa.ps1 -Name gmsa-admonsch -Computer <SERWER-krótka-nazwa>` i `ad-grupy.ps1`. Do grupy `ADMonitoring-Czyszczenie` dodaj osoby, które mogą usuwać dane, albo zostaw ją pustą.
2. Na `<SERWER>`: `konta-bazy.ps1 -SchemaAccount '<NB>\gmsa-admonsch$'`. Na SQL Serverze zamiast tego uruchom ponownie `sqlserver-bazy.sql` z parametrami z nagłówka.
3. Od razu potem `install-server.ps1` z dodatkowym `-SchemaAccount '<NB>\gmsa-admonsch$'`. Między krokiem 2 i 3 zbieranie działa, stoi tylko archiwizacja.

Hasło `admon_purge` i opcje `--user` i `--operator` przestają działać. Zadania harmonogramu, które usuwały dane jako SYSTEM, trzeba zastąpić ręcznym poleceniem.

**Do 1.12.1:** zaktualizuj serwer. Agenty (AD i plików) mają tylko dokładniejsze pilnowanie limitu kolejki, więc można je zaktualizować później.

**Do 1.12:** nowości są tylko w panelu, więc wystarczy zaktualizować serwer; baza się nie zmienia.

**Do 1.11.1:** poprawka alertów masowych na plikach i reguł własnych z progiem: przy nadrabianiu zaległości mogły pominąć całą serię. Od 1.13 `purge` działa tylko na koncie osoby.

**Do 1.11:** audyt plików jest wyłączony, dopóki nie przejdziesz kroku [5.13](#513-serwery-plików-opcjonalnie). Później przy każdej aktualizacji uruchom też `install-agent-pliki.ps1`.

**Do 1.10:** po pierwszej synchronizacji katalogu mogą pojawić się alerty **Niebezpieczny szablon certyfikatu** dla szablonów, które istnieją od dawna. Każdy pojawia się raz.

## 8. Gdy coś nie działa
Usługi piszą do dziennika Application, źródła `ADMonitoringAgent`, `ADMonitoringFiles`, `ADMonitoringIngest`, `ADMonitoringPanel`, `ADMonitoringMaintenance`.

| Objaw | Przyczyna |
|---|---|
| Usługi działają, API odpowiada 503 | baza nie działa albo `ADMonitoringMaintenance` nie założył jeszcze schematu |
| Kolejka agenta rośnie | port 8443 (reguła wpuszcza tylko adres z `-AgentIp`), certyfikat agenta, `AllowedAgents` unieważniony certyfikat albo brak dostępu do CRL z `<SERWER>` lub `<WEC>` |
| Synchronizacja domeny stoi | dziennik agenta podaje domenę, połączenie i sposób logowania. LDAPS/StartTLS: kontroler nie ma certyfikatu albo `<WEC>` mu nie ufa. Certyfikat: CA nie jest w NTAuth tego lasu albo numer seryjny w koncie się nie zgadza. Hasło: zmienione w AD albo wymieniono certyfikat `<WEC>` (wpisz hasło ponownie). Konto usługi: brak zaufania do `<DOMENA_WEC>` |
| Przy GPO „treści jeszcze nie ma” | na kontrolerze PDC: `Get-WinEvent ADMonitoring-GPO` (event 9101 to treść, 9109 to błąd) i wynik zadania `ADMonitoring-GPO`; na `<WEC>`: subskrypcja tego dziennika. Gdy skrypt działał przed aktualizacją agenta, usuń na PDC `C:\ProgramData\ADMonitoring\gpo-stan.json`, a następny przebieg wyśle wszystko od nowa |
| Strona **Pliki** pusta | na serwerze plików: `auditpol /get /category:"Object Access"` (audyt z GPO działa?) i `pliki-sacl.ps1 -Path ... -Show`; na `<WEC>`: `wecutil gr ADMonitoring-Pliki`, dziennik `ADMonitoring-Files/Operational` i usługa `ADMonitoringFiles` |
| Powiadomienia czekają | **Administracja > Powiadomienia** pokazuje ostatni błąd kanału; **Wyślij próbę** sprawdza go od razu. Najczęściej zapora między `<SERWER>` a odbiorcą albo certyfikat odbiorcy, któremu `<SERWER>` nie ufa |
| SSO odpowiada „wymaga Kerberosa” | wejście po adresie IP albo skróconej nazwie, brak SPN, brak `AuthServerAllowlist` |
| Logowanie działa, ale „brak dostępu” | konto nie jest w `ADMonitoring` ani `ADMonitoring-Admins` |
