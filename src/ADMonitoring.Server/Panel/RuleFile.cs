using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using ADMonitoring.Core;

namespace ADMonitoring.Server;

/// <summary>Reguła własna w pliku wymiany: to samo co w panelu, bez danych o tym, kto i kiedy ją zapisał. Format opisuje docs/format-regul.md.</summary>
public sealed record RuleEntry
{
    /// <summary>Po nim import rozpoznaje regułę, która już jest. Można pominąć.</summary>
    public string? Id { get; init; }
    public string Name { get; init; } = "";
    public string Description { get; init; } = "";
    public string Severity { get; init; } = "medium";
    public bool Enabled { get; init; } = true;
    public string? BasedOn { get; init; }
    public string[] Domains { get; init; } = [];
    public RuleMatch Match { get; init; } = new();
    public ThresholdSpec? Threshold { get; init; }

    public static RuleEntry From(CustomRule r) => new() { Id = r.Id, Name = r.Name, Description = r.Description, Severity = r.Severity, Enabled = r.Enabled, BasedOn = r.BasedOn, Domains = r.Domains, Match = r.Match, Threshold = r.Threshold };
    public CustomRule ToRule(string id) => new() { Id = id, Name = Name?.Trim() ?? "", Description = Description?.Trim()!, Severity = Severity, Enabled = Enabled, BasedOn = BasedOn, Domains = Domains, Match = Match, Threshold = Threshold };
}
public sealed record RuleFileContent(string Format, int Version, DateTime ExportedAt, string AppVersion, IReadOnlyList<RuleEntry> Rules);

/// <summary>Co import zrobi z jedną regułą. State: new, same, differs, error. Action: add, replace, copy, skip.</summary>
public sealed record ImportItem(string File, string Name, string State, string Action, CustomRule? Rule, string? Existing, string? Error, IReadOnlyList<string> Warnings);

/// <summary>Plik wybrany do importu: JSON albo ZIP z plikami JSON.</summary>
public sealed record UploadedFile(string Name, byte[] Data);
public sealed record RuleText(string Name, string Text);

public static partial class RuleFile
{
    /// <summary>Jedna reguła i wszystkie razem, liczone tak jak w eksporcie. Import przyjmuje trochę więcej, więc każdy eksport da się wczytać z powrotem.</summary>
    public const int MaxRuleBytes = 64 * 1024, MaxTotalBytes = 32 * 1024 * 1024, MaxImportBytes = 48 * 1024 * 1024;
    public const string Format = "admonitoring-rules";
    public const int Version = 1, MaxRules = 5000;
    public static readonly string[] Modes = ["skip", "replace", "copy"];
    // literówka w nazwie pola poszerzyłaby regułę bez słowa ostrzeżenia, więc nieznane i powtórzone pola są błędem
    private static readonly JsonSerializerOptions Strict = new(Json.Options) { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, AllowDuplicateProperties = false, WriteIndented = true };

    public static byte[] Write(IEnumerable<CustomRule> rules, DateTime now, string appVersion) =>
        JsonSerializer.SerializeToUtf8Bytes(new RuleFileContent(Format, Version, now, appVersion, [.. rules.Select(RuleEntry.From)]), Strict);

    /// <summary>ZIP, w nim każda reguła w osobnym pliku.</summary>
    public static byte[] WriteZip(IEnumerable<CustomRule> rules, DateTime now, string appVersion)
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, true))
            foreach (var x in rules) { using var e = zip.CreateEntry(FileName(x) + ".json", CompressionLevel.Optimal).Open(); e.Write(Write([x], now, appVersion)); }
        return ms.ToArray();
    }
    /// <summary>Nazwa reguły bez znaków, których nie przyjmie któryś z systemów plików; id odróżnia reguły o tej samej nazwie.</summary>
    public static string FileName(CustomRule r)
    {
        var plain = new string([.. r.Name.ToLowerInvariant().Replace('ł', 'l').Normalize(NormalizationForm.FormD).Where(c => CharUnicodeInfo.GetUnicodeCategory(c) != UnicodeCategory.NonSpacingMark)]);
        var n = NotPlain().Replace(plain, "-").Trim('-'); n = n[..Math.Min(n.Length, 60)].Trim('-'); return n.Length == 0 ? r.Id : $"{n}-{r.Id}";
    }

    /// <summary>Rozpakowuje tylko do pamięci i liczy bajty w trakcie: rozmiar podany w ZIP-ie może być nieprawdziwy.</summary>
    public static (Txt? Error, List<RuleText> Files) Open(IReadOnlyList<UploadedFile> files)
    {
        var l = new List<RuleText>(); long left = MaxImportBytes; var big = new Txt($"Pliki są za duże: najwyżej {MaxRules} plików i {MaxImportBytes / 1024 / 1024} MB po rozpakowaniu.", $"The files are too large: at most {MaxRules} files and {MaxImportBytes / 1024 / 1024} MB unpacked.");
        bool Add(string name, Stream s)
        {
            using var ms = new MemoryStream(); var buf = new byte[81920];
            for (int n; (n = s.Read(buf)) > 0;) { if ((left -= n) < 0) return false; ms.Write(buf, 0, n); }
            ms.Position = 0; using var t = new StreamReader(ms, Encoding.UTF8); l.Add(new(name, t.ReadToEnd())); return l.Count <= MaxRules;
        }
        foreach (var f in files)
        {
            using var s = new MemoryStream(f.Data);
            if (!f.Data.AsSpan().StartsWith("PK"u8)) { if (!Add(f.Name, s)) return (big, []); continue; }
            try
            {
                using var zip = new ZipArchive(s, ZipArchiveMode.Read); var before = l.Count;
                // __MACOSX i ._ to dodatki pakowania na macOS, a nie reguły
                foreach (var e in zip.Entries.Where(e => e.Name.EndsWith(".json", StringComparison.OrdinalIgnoreCase) && !e.Name.StartsWith("._", StringComparison.Ordinal) && !e.FullName.StartsWith("__MACOSX/", StringComparison.Ordinal)))
                { using var d = e.Open(); if (!Add(e.FullName, d)) return (big, []); }
                if (l.Count == before) return (new($"W archiwum {f.Name} nie ma plików JSON.", $"There are no JSON files in {f.Name}."), []);
            }
            catch (Exception ex) when (ex is InvalidDataException or NotSupportedException or IOException) { return (new($"Nie da się odczytać archiwum {f.Name}: jest uszkodzone albo zaszyfrowane.", $"Cannot read the archive {f.Name}: it is damaged or encrypted."), []); }
        }
        return l.Count == 0 ? (new("Nie wybrano pliku.", "No file selected."), l) : (null, l);
    }

    public static Txt? TooLarge(CustomRule r) => Write([r], DateTime.UnixEpoch, "0").Length > MaxRuleBytes ? new($"Reguła jest za duża (najwyżej {MaxRuleBytes / 1024} KB). Skróć opis albo podziel listy.", $"The rule is too large ({MaxRuleBytes / 1024} KB at most). Shorten the description or split the lists.") : null;
    /// <summary>Czy cały zestaw da się wyeksportować i wczytać z powrotem.</summary>
    public static Txt? TooMany(IReadOnlyCollection<CustomRule> all) => all.Count > MaxRules || all.Sum(r => (long)Write([r], DateTime.UnixEpoch, "0").Length) > MaxTotalBytes ? new($"Za dużo reguł własnych: najwyżej {MaxRules} i {MaxTotalBytes / 1024 / 1024} MB razem.", $"Too many custom rules: at most {MaxRules} and {MaxTotalBytes / 1024 / 1024} MB in total.") : null;

    /// <summary>Plan importu: nic nie zapisuje. Błąd całego pliku albo lista reguł z decyzją dla każdej.</summary>
    public static (Txt? Error, List<ImportItem> Items) Plan(IReadOnlyList<RuleText> files, IReadOnlyList<CustomRule> existing, string mode, bool disabled, IReadOnlyCollection<string> domains, bool en)
    {
        var items = new List<ImportItem>(); var ids = new HashSet<string>(); var taken = new HashSet<string>(); var names = existing.Select(r => r.Name).ToHashSet(StringComparer.CurrentCultureIgnoreCase); var no = 0;
        foreach (var file in files)
        {
            var (bad, doc) = Rules(file.Text); using var _ = doc;
            // przy jednym pliku nie ma czego wczytać; przy wielu zły plik nie blokuje pozostałych
            if (bad is { } e) { if (files.Count == 1) return (e, []); items.Add(new(file.Name, file.Name, "error", "skip", null, null, e.For(en), [])); continue; }
            foreach (var x in doc!.RootElement.GetProperty("rules").EnumerateArray()) One(file.Name, x);
        }
        return items.Count > MaxRules ? (new($"Import może mieć najwyżej {MaxRules} reguł.", $"An import can have at most {MaxRules} rules."), []) : (null, items);

        void One(string file, JsonElement x)
        {
            no++; var name = x.ValueKind == JsonValueKind.Object && x.TryGetProperty("name", out var nm) && nm.ValueKind == JsonValueKind.String && nm.GetString()!.Trim() is { Length: > 0 } t ? t.Clip(120) : new Txt($"reguła nr {no}", $"rule no. {no}").For(en);
            void Error(Txt e) => items.Add(new(file, name, "error", "skip", null, null, e.For(en), []));
            RuleEntry entry;
            try { entry = x.Deserialize<RuleEntry>(Strict) ?? throw new JsonException(); }
            catch (JsonException ex) { Error(new($"Nieznane, powtórzone lub błędne pole: {ex.Path ?? "?"}. {Reason(ex)}", $"Unknown, repeated or invalid field: {ex.Path ?? "?"}. {Reason(ex)}")); return; }
            if (entry.Id is { Length: > 0 } fid && !IdFormat().IsMatch(fid)) { Error(new("Błędne pole id: ma być c- i 10 znaków 0-9, a-f. Można je usunąć z pliku.", "Invalid id field: expected c- and 10 characters 0-9, a-f. It can be removed from the file.")); return; }
            var id = string.IsNullOrEmpty(entry.Id) ? NewId() : entry.Id; var rule = entry.ToRule(id);
            if ((CustomRules.Validate(rule) ?? TooLarge(rule)) is { } err) { Error(err); return; }
            if (!ids.Add(id)) { Error(new("To samo id ma wcześniejsza reguła w tym imporcie.", "An earlier rule in this import has the same id.")); return; }
            // najpierw id, potem nazwa; jedną istniejącą regułę może zastąpić tylko jedna z pliku
            var old = existing.FirstOrDefault(r => r.Id == id && !taken.Contains(r.Id)) ?? existing.FirstOrDefault(r => r.Name.Equals(rule.Name, StringComparison.CurrentCultureIgnoreCase) && !taken.Contains(r.Id));
            var warnings = Warnings(rule, domains).Select(w => w.For(en)).ToList();
            if (old is null)
            {
                // id należy do reguły zajętej już przez wcześniejszą pozycję z pliku: nie wolno jej nadpisać
                if (existing.Any(r => r.Id == id)) rule = rule with { Id = NewId() };
                names.Add(rule.Name); items.Add(new(file, rule.Name, "new", "add", rule with { Enabled = rule.Enabled && !disabled }, null, null, warnings)); return;
            }
            taken.Add(old.Id);
            if (Same(rule, old)) { items.Add(new(file, rule.Name, "same", "skip", rule, old.Name, null, warnings)); return; }
            rule = mode == "copy" ? rule with { Id = NewId(), Name = Free(rule.Name, names) } : rule with { Id = old.Id };
            items.Add(new(file, rule.Name, "differs", mode, rule with { Enabled = rule.Enabled && !disabled }, old.Name, null, warnings));
        }
    }

    /// <summary>Sprawdza nagłówek pliku; po błędzie dokumentu nie ma.</summary>
    private static (Txt? Error, JsonDocument? Doc) Rules(string text)
    {
        JsonDocument doc; try { doc = JsonDocument.Parse(text); } catch (JsonException) { return (new("To nie jest poprawny plik JSON.", "This is not a valid JSON file."), null); }
        if (Header(doc.RootElement) is { } e) { doc.Dispose(); return (e, null); }
        return (null, doc);
    }
    private static Txt? Header(JsonElement file)
    {
        if (file.ValueKind != JsonValueKind.Object || !file.TryGetProperty("format", out var f) || f.ValueKind != JsonValueKind.String || f.GetString() != Format) return new("To nie jest plik z regułami ADMonitoring (brak pola format).", "This is not an ADMonitoring rules file (the format field is missing).");
        if (!file.TryGetProperty("version", out var v) || v.ValueKind != JsonValueKind.Number || !v.TryGetInt32(out var ver) || ver < 1) return new("Plik nie ma poprawnego numeru wersji.", "The file has no valid version number.");
        if (ver > Version) return new($"Plik ma format w wersji {ver}, a ten serwer zna najwyżej {Version}. Zaktualizuj ADMonitoring.", $"The file uses format version {ver}; this server knows up to {Version}. Update ADMonitoring.");
        if (!file.TryGetProperty("rules", out var list) || list.ValueKind != JsonValueKind.Array) return new("Plik nie ma listy reguł (pole rules).", "The file has no list of rules (the rules field).");
        return list.GetArrayLength() is 0 or > MaxRules ? new($"Plik musi mieć od 1 do {MaxRules} reguł.", $"The file must have 1 to {MaxRules} rules.") : null;
    }

    /// <summary>Skrót pliku, opcji i wszystkich reguł w chwili podglądu. Zmiana czegokolwiek z nich wymaga nowego podglądu.</summary>
    public static string Token(IEnumerable<Setting> settings, IReadOnlyList<RuleText> files, string mode, bool disabled) => Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(
        JsonSerializer.Serialize(new { files, mode, disabled, rules = settings.Where(s => s.Key.StartsWith(CustomRules.Prefix, StringComparison.Ordinal)).OrderBy(s => s.Key, StringComparer.Ordinal).Select(s => new { s.Key, s.Value, s.UpdatedAt }) }))));
    public static readonly Txt Outdated = new("Reguły albo opcje zmieniły się od podglądu. Nic nie zapisano; sprawdź odświeżony podgląd i potwierdź ponownie.", "The rules or options changed since the preview. Nothing was saved; check the refreshed preview and confirm again.");
    public static string NewId() => "c-" + Guid.NewGuid().ToString("N")[..10];
    private static bool Same(CustomRule a, CustomRule b) { static string S(CustomRule r) => JsonSerializer.Serialize(RuleEntry.From(r) with { Id = null }, Json.Options); return S(a) == S(b); }
    private static string Free(string name, HashSet<string> names) { for (var i = 2; ; i++) { var s = $" ({i})"; var n = name[..Math.Min(name.Length, 120 - s.Length)] + s; if (names.Add(n)) return n; } }
    /// <summary>Druga część komunikatu serializera bez nazw typów z programu.</summary>
    private static string Reason(JsonException ex) => Quoted().Match(ex.Message) is { Success: true } m && !m.Value.Contains("ADMonitoring.") && !m.Value.Contains("System.") ? m.Value : "";

    /// <summary>Reguła z innej instalacji bywa poprawna, ale nigdy nie zadziała: dotyczy domeny, której tu nie ma.</summary>
    private static IEnumerable<Txt> Warnings(CustomRule r, IReadOnlyCollection<string> domains)
    {
        var ous = new[] { r.Match.Actor, r.Match.Target, r.Match.Member }.OfType<SubjectFilter>().SelectMany(s => s.InOus).Select(o => string.Join('.', o.Split(',').Where(p => p.StartsWith("DC=", StringComparison.OrdinalIgnoreCase)).Select(p => p[3..])));
        foreach (var d in r.Domains.Concat(ous).Distinct(StringComparer.OrdinalIgnoreCase).Where(d => !domains.Contains(d, StringComparer.OrdinalIgnoreCase)))
            yield return new($"Domena {d} nie jest monitorowana na tym serwerze.", $"Domain {d} is not monitored on this server.");
    }
    /// <summary>Pełne SID-y kont i grup z domen, których nie ma w katalogu tej instalacji.</summary>
    public static IEnumerable<string> DomainSids(CustomRule r) => CustomRules.Sids(r).Where(s => s.StartsWith("S-1-5-21-", StringComparison.Ordinal)).Distinct();

    [GeneratedRegex("[^a-z0-9]+")] private static partial Regex NotPlain();
    [GeneratedRegex("^c-[0-9a-f]{10}$")] private static partial Regex IdFormat();
    [GeneratedRegex("'[^']{1,60}'")] private static partial Regex Quoted();
}
