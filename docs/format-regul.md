# Format pliku z regułami własnymi

Pliki z eksportu **Administracja > Reguły alertów**:

- **Eksportuj wszystkie (ZIP)**: archiwum, w którym każda reguła ma osobny plik JSON. Nazwa pliku to nazwa reguły i jej `id`.
- **Eksportuj** przy regule: jeden plik JSON.

Import przyjmuje ZIP, plik JSON albo kilka zaznaczonych naraz, także złożonych ręcznie. Jeden JSON może mieć jedną regułę albo wiele. Reguły można więc przenosić między instalacjami, trzymać w repozytorium i pisać ręcznie. JSON jest w UTF-8:

```json
{
  "format": "admonitoring-rules",
  "version": 1,
  "exportedAt": "2026-01-15T10:00:00Z",
  "appVersion": "1.12.0",
  "rules": [
    {
      "id": "c-0123456789",
      "name": "Zmiana składu grupy Płace",
      "description": "Zgłaszać do działu kadr",
      "severity": "high",
      "enabled": true,
      "domains": ["contoso.test"],
      "match": {
        "actions": ["member_added", "member_removed"],
        "actor": { "isNot": ["CONTOSO\\svc-idm"] },
        "target": { "is": ["CONTOSO\\Płace"] }
      },
      "threshold": { "count": 1, "minutes": 60, "groupBy": "target" }
    }
  ]
}
```

## Plik
| Pole | Znaczenie |
|---|---|
| `format` | zawsze `admonitoring-rules`, wymagane |
| `version` | wersja formatu, teraz `1`, wymagane; serwer odmawia pliku w nowszej wersji, niż zna |
| `exportedAt`, `appVersion` | informacyjne, import ich nie czyta |
| `rules` | od 1 do 5000 reguł, wymagane |

## Reguła
| Pole | Znaczenie |
|---|---|
| `id` | `c-` i 10 znaków `0-9a-f`. Po nim import rozpoznaje regułę, która już jest. Pisząc regułę ręcznie, pomiń je |
| `name` | nazwa do 120 znaków, wymagane |
| `description` | opis |
| `severity` | `critical`, `high`, `medium` (domyślnie) albo `low` |
| `enabled` | `true` (domyślnie) albo `false` |
| `basedOn` | identyfikator reguły wbudowanej, z której zrobiono kopię; tylko informacja |
| `domains` | domeny; pusta lista znaczy wszystkie |
| `match` | warunki, wszystkie muszą być spełnione naraz; wymagane jest przynajmniej jedno z: `eventIds`, `categories`, `actions`, `attributes` |
| `threshold` | bez niego każde pasujące zdarzenie daje alert |

### `match`
| Pole | Znaczenie |
|---|---|
| `eventIds` | numery eventów Windows |
| `categories`, `actions` | kategorie i akcje ADMonitoring; najprościej wziąć je z eksportu podobnej reguły |
| `success` | `true` udane, `false` nieudane, brak pola: oba |
| `computers` | komputery, na których powstał event; `*` zastępuje dowolny ciąg |
| `onDomainControllers` | `true`: tylko kontrolery domeny |
| `actor`, `target`, `member` | kto to zrobił, czego dotyczy, kogo dodano lub usunięto (niżej) |
| `attributes` | nazwy zmienionych atrybutów AD |
| `fields` | lista `{ "field", "op", "value" }`. Pole: kolumna eventu (np. `objectClass`, `sourceIp`) albo `data.NazwaPola`. Operator: `eq`, `ne`, `like`, `notlike`, `contains`, `notcontains`, `regex` |

`actor`, `target` i `member` mają te same pola:

| Pole | Znaczenie |
|---|---|
| `is`, `isNot` | nazwa, `DOMENA\nazwa`, SID, DN albo wzorzec z `*` |
| `inGroups` | lista `{ "sid", "name" }`: ta grupa i jej członkowie, także przez grupy zagnieżdżone |
| `inOus` | DN jednostek organizacyjnych, razem z OU w środku |
| `excludeMachines` | `true`: bez kont komputerów i SYSTEM-u |

### `threshold`
`count` (1-20000) zdarzeń w `minutes` (1-1440) minut, liczone osobno dla każdej wartości `groupBy`. Z polem `distinct` liczą się różne wartości, a nie zdarzenia. Dozwolone wartości obu pól: `actor`, `target`, `member`, `source`, `computer`, `object`, `domain`.

## Zasady importu
- Nieznane, powtórzone albo błędne pole odrzuca tę regułę, a pozostałe z pliku można wczytać. Dzięki temu literówka w nazwie warunku nie poszerzy reguły po cichu.
- Istniejącą regułę import rozpoznaje po `id`, a gdy go nie znajdzie, po nazwie.
- Zapis jest w całości albo wcale: jeśli baza odmówi w połowie albo ktoś zmienił reguły od podglądu, nie zmieni się żadna reguła.
- Wszystkie wybrane pliki to jeden import ze wspólnym podglądem. Zły plik wśród kilku jest pomijany z podaniem przyczyny.
- W ZIP-ie liczą się pliki `.json`, także w podfolderach; inne są pomijane. Archiwum zaszyfrowane jest odrzucane.
- Limity instalacji: 5000 reguł, 64 KB na regułę, 32 MB razem. Import przyjmuje do 48 MB po rozpakowaniu, więc eksport mieszczący się w tych limitach zawsze da się wczytać z powrotem. Większa reguła zapisana przed wersją 1.13 działa dalej, ale przy następnym zapisie trzeba ją skrócić.
- Plik zawiera nazwy domen, kont, grup i ich SID-y. Zanim go komuś wyślesz, przejrzyj go.
