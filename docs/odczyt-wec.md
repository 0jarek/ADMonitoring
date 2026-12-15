# Odczyt Forwarded Events na Server 2025 (26100.32860), 2026-12-11

Filtry po EventID, Level i EventRecordID wywracają usługę EventLog (`wevtsvc.dll`, c0000420). Filtr po czasie u nas zadziałał, ale inni zgłaszają awarie, więc go nie używamy:
[zgłoszenie 1](https://learn.microsoft.com/en-us/answers/questions/5984678/get-winevent-filtered-query-against-forwardedevent),
[zgłoszenie 2](https://learn.microsoft.com/en-us/answers/questions/2241731/problem-accessing-forwardedevents-on-2025-windows).

Odczyt bez filtra, sprawdzony na serwerze WEC. Usługa EventLog przetrwała wszystkie kroki:

| Test | Wynik |
|---|---|
| Wznowienie z zakładki | 1000 z 1000 zdarzeń zgodnych |
| Przejście archiwum -> bieżący dziennik | numeracja ciągła: 303104 -> 303105 |
| Subskrypcja na żywo, 150 s | 1315 z 1315, bez powtórzeń i zmian kolejności |
| Odpytywanie co 2 s | bez braków w odczytanym zakresie (1310) |
| Przepustowość w PowerShell | ok. 500 zdarzeń/s |
| Opóźnienie od powstania zdarzenia | mediana ok. 26 s, maks. ok. 33 s |

## Pułapka
Gdy zakładka wskazuje pozycję, która jest już tylko w archiwum, Windows **nie zgłasza błędu**: odczyt rusza od najstarszego zdarzenia w bieżącym dzienniku. Agent musi więc porównać numer pierwszego zdarzenia z ostatnim zapisanym i brakujący zakres doczytać z plików `D:\WEC\Archive-ForwardedEvents-*.evtx`.

Odczyt archiwum paczkami (BatchSize 256) po przewinięciu (`Seek`) potrafi się wywrócić błędem „The array bounds are invalid” (RPC_X_BAD_ARRAY_BOUNDS). Ten sam zakres czytany po jednym zdarzeniu przechodzi bez błędu. Agent po takim błędzie otwiera plik od ostatniego przeczytanego zdarzenia i czyta dalej po jednym. Wcześniej agent ponawiał odczyt w kółko i stał w miejscu, a nowe zdarzenia nie docierały do panelu.

Restart całego serwera w trakcie pracy agenta: bez strat. Niesprawdzone: archiwizacja dziennika dokładnie w chwili odczytu.
