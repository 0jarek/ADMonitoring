using System.Globalization;
using ADMonitoring.Core;

namespace ADMonitoring.Server;

/// <summary>
/// Jedyny kod, który usuwa dane. Uruchamia go administrator na serwerze, z hasłem do osobnego konta bazy; żadna usługa ani panel tego nie potrafi.
/// Usuwa całe miesiące. Kto, co i dlaczego trafia do dziennika utrzymania i dziennika Windows przed usunięciem.
/// </summary>
public sealed class PurgeCommand(IPurgeStore store, TextWriter o, Func<string, string?> ask, Action<string> windowsLog, string who)
{
    public const string Usage = """
        Użycie (wiersz polecenia administratora na serwerze ADMonitoring):
          ADMonitoring.Server.exe purge list
              miesiące w bazie i w archiwum; nic nie zmienia
          ADMonitoring.Server.exe purge delete --before RRRR-MM --reason "powód"
              usuwa na stałe wszystkie miesiące przed podanym, z bazy i z archiwum
          ADMonitoring.Server.exe purge delete --by-policy --reason "powód"
              usuwa na stałe miesiące starsze niż okres przechowywania z polityki
          ADMonitoring.Server.exe purge policy --archive N|never --keep N|never --reason "powód"
              zmienia politykę: po ilu miesiącach do archiwum i jak długo przechowywać
        Opcje:
          --user KONTO   konto SQL Servera; bez tej opcji bieżące konto Windows (PostgreSQL zawsze używa admon_purge)
          --files        baza operacji na plikach zamiast bazy zdarzeń AD (list, delete i policy; ta baza nie ma archiwum)
          --operator KTO osoba albo numer zadania; wymagane, gdy polecenie działa jako SYSTEM lub konto komputera
          --yes          bez pytania o potwierdzenie
        Hasło do bazy program pyta przy starcie. Można je też podać na wejściu standardowym.
        """;

    private string? _operator;
    private async Task Record(string op, string details, CancellationToken ct, Func<string, Task>? save = null)
    {
        var d = $"{details}; wykonał: {_operator ?? who}"; await (save is null ? store.LogAsync(op, d, ct) : save(d));
        // wpis w bazie już jest; brak kopii w dzienniku Windows nie może przerwać ani udawać, że nic się nie zmieniło
        try { windowsLog($"Utrzymanie [{op}] {d}"); } catch (Exception ex) { o.WriteLine($"UWAGA: wpis jest w dzienniku bazy, ale nie w dzienniku Windows: {ex.Message}"); }
    }

    /// <summary>Zadania i zdalne narzędzia działają jako konto komputera albo SYSTEM: bez nazwiska nie wiadomo, kto to zrobił.</summary>
    private void Identify(Dictionary<string, string> x)
    {
        var anonymous = who.EndsWith('$') || who.EndsWith("\\SYSTEM", StringComparison.OrdinalIgnoreCase);
        if (!x.TryGetValue("--operator", out var p)) { if (anonymous) throw new InvalidOperationException($"polecenie działa na koncie {who}, które nie wskazuje osoby; podaj --operator \"imię i nazwisko albo numer zadania\""); return; }
        if (p.Trim() is not { Length: >= 3 and <= 100 } n || n.Any(char.IsControl)) throw new InvalidOperationException("--operator: od 3 do 100 znaków");
        _operator = $"{n} (podane przez operatora; konto {who})";
    }

    /// <summary>Wartość opcji albo null; nieznana opcja to błąd, żeby literówka nie zmieniła zakresu usuwania.</summary>
    internal static Dictionary<string, string> Options(string[] args)
    {
        var d = new Dictionary<string, string>();
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i] is "--by-policy" or "--yes" or "--files") { d[args[i]] = ""; continue; }
            if (args[i] is not ("--before" or "--reason" or "--archive" or "--keep" or "--user" or "--operator")) throw new InvalidOperationException($"nieznana opcja: {args[i]}");
            if (i + 1 >= args.Length || args[i + 1].StartsWith("--", StringComparison.Ordinal)) throw new InvalidOperationException($"brak wartości po {args[i]}");
            d[args[i]] = args[++i];
        }
        return d;
    }

    private static int? Months(string v) => v == "never" ? null : int.TryParse(v, NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : throw new InvalidOperationException($"okres musi być liczbą miesięcy albo never: {v}");
    private static string Text(int? months) => months is { } n ? $"po {n} mies." : "nigdy";
    private static string Reason(Dictionary<string, string> x) => x.GetValueOrDefault("--reason")?.Trim() is { Length: >= 5 and <= 500 } r ? r : throw new InvalidOperationException("podaj --reason, od 5 do 500 znaków");

    public async Task<int> RunAsync(string verb, Dictionary<string, string> x, DateTime now, CancellationToken ct)
    {
        var policy = await store.PolicyAsync(ct);
        if (verb != "list") Identify(x);
        if (verb == "policy")
        {
            var reason = Reason(x);
            var noArchive = x.ContainsKey("--files"); if (noArchive && x.GetValueOrDefault("--archive", "never") != "never") throw new InvalidOperationException("baza plików nie ma archiwum");
            if (!x.TryGetValue("--archive", out var a) && !noArchive || !x.TryGetValue("--keep", out var k)) throw new InvalidOperationException("podaj --archive i --keep");
            var p = MaintenanceRunner.Validate(new(Months(a ?? "never"), Months(k)));
            var change = $"archiwum {Text(policy.ArchiveAfterMonths)} -> {Text(p.ArchiveAfterMonths)}, usuwanie {Text(policy.DeleteAfterMonths)} -> {Text(p.DeleteAfterMonths)}";
            o.WriteLine($"Zmiana polityki: {change}");
            if (!x.ContainsKey("--yes") && ask("Zapisać? Wpisz TAK: ")?.Trim() != "TAK") { o.WriteLine("Przerwano, nic nie zmieniono."); return 1; }
            await Record("retention", $"{change}; powód: {reason}", ct, d => store.SetPolicyAsync(p, "retention", d, ct));
            o.WriteLine("Zapisano."); return 0;
        }

        DateOnly? before = null; string why = "";
        if (verb == "delete")
        {
            why = Reason(x);
            if (x.ContainsKey("--by-policy") == x.ContainsKey("--before")) throw new InvalidOperationException("podaj dokładnie jedno: --before albo --by-policy");
            var current = new DateOnly(now.Year, now.Month, 1);
            if (x.TryGetValue("--before", out var b)) before = DateOnly.TryParseExact(b + "-01", "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var v) ? v : throw new InvalidOperationException($"--before musi mieć postać RRRR-MM: {b}");
            else before = policy.DeleteAfterMonths is { } keep ? current.AddMonths(-keep) : throw new InvalidOperationException("polityka nie przewiduje usuwania; podaj --before");
            if (before > current) throw new InvalidOperationException("bieżącego miesiąca nie można usunąć");
        }

        var months = new List<(DateOnly Month, bool Archive, long Events)>();
        foreach (var arch in new[] { true, false }) months.AddRange((await store.MonthsAsync(arch, ct)).Select(m => (m.Month, arch, m.Events)));
        months = [.. months.OrderBy(m => m.Month).ThenByDescending(m => m.Archive)];
        o.WriteLine($"Polityka: archiwum {Text(policy.ArchiveAfterMonths)}, usuwanie {Text(policy.DeleteAfterMonths)}");
        o.WriteLine("Miesiąc  Gdzie         Eventy");
        foreach (var m in months) o.WriteLine($"{m.Month:yyyy-MM}  {(m.Archive ? "archiwum" : "baza główna"),-11}  {m.Events,12:N0}{(m.Month < before ? "  DO USUNIĘCIA" : before is null && policy.DeleteAfterMonths is { } d && MaintenanceRunner.IsOlder(m.Month, d, now) ? "  po okresie przechowywania" : "")}");
        if (months.Count == 0) o.WriteLine("(brak danych)");
        if (before is null) return 0;

        var drop = months.Where(m => m.Month < before).ToList();
        if (drop.Count == 0) { o.WriteLine($"Nie ma danych sprzed {before:yyyy-MM}."); return 0; }
        var total = drop.Sum(m => m.Events);
        o.WriteLine(); o.WriteLine($"Zostanie usuniętych na stałe {total:N0} eventów sprzed {before:yyyy-MM}. Tego nie da się cofnąć.");
        if (!x.ContainsKey("--yes") && ask($"Aby potwierdzić, wpisz liczbę eventów ({total}): ")?.Trim() != total.ToString(CultureInfo.InvariantCulture)) { o.WriteLine("Przerwano, nic nie usunięto."); return 1; }

        long done = 0;
        await Record("purge", $"początek usuwania {total} eventów sprzed {before:yyyy-MM}; powód: {why}", ct);     // ślad powstaje przed usunięciem
        try
        {
            foreach (var m in drop)
            {
                var n = await store.DropMonthAsync(m.Month, m.Archive, ct); done += n;
                await Record("purge", $"{m.Month:yyyy-MM} ({(m.Archive ? "archiwum" : "baza główna")}): usunięto {n} eventów", ct);
                o.WriteLine($"{m.Month:yyyy-MM} {(m.Archive ? "archiwum" : "baza główna")}: usunięto {n:N0}");
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // usuniętych miesięcy nie da się cofnąć, więc wynik musi mówić, co naprawdę się stało
            o.WriteLine($"PRZERWANO po usunięciu {done:N0} eventów: {ex.Message}");
            await Record("purge", $"przerwano po usunięciu {done} eventów: {ex.Message}", CancellationToken.None);
            return 1;
        }
        o.WriteLine($"Gotowe, usunięto {done:N0} eventów."); return 0;
    }

    /// <summary>Hasło bez wyświetlania; przy przekierowanym wejściu pierwsza linia.</summary>
    public static string ReadPassword(string prompt)
    {
        if (Console.IsInputRedirected) return Console.ReadLine() ?? "";
        Console.Write(prompt); var s = new System.Text.StringBuilder();
        while (Console.ReadKey(true) is { Key: not ConsoleKey.Enter } k)
            if (k.Key == ConsoleKey.Backspace) { if (s.Length > 0) s.Length--; } else if (!char.IsControl(k.KeyChar)) s.Append(k.KeyChar);
        Console.WriteLine(); return s.ToString();
    }
}
