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
public sealed record ImportItem(string Name, string State, string Action, CustomRule? Rule, string? Existing, string? Error, IReadOnlyList<string> Warnings);

public static partial class RuleFile
{
    public const string Format = "admonitoring-rules";
    public const int Version = 1, MaxRules = 5000;
    public static readonly string[] Modes = ["skip", "replace", "copy"];
    // literówka w nazwie pola poszerzyłaby regułę bez słowa ostrzeżenia, więc nieznane i powtórzone pola są błędem
    private static readonly JsonSerializerOptions Strict = new(Json.Options) { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, AllowDuplicateProperties = false, WriteIndented = true };

    public static byte[] Write(IEnumerable<CustomRule> rules, DateTime now, string appVersion) =>
        JsonSerializer.SerializeToUtf8Bytes(new RuleFileContent(Format, Version, now, appVersion, [.. rules.Select(RuleEntry.From)]), Strict);

    /// <summary>Plan importu: nic nie zapisuje. Błąd całego pliku albo lista reguł z decyzją dla każdej.</summary>
    public static (Txt? Error, List<ImportItem> Items) Plan(string text, IReadOnlyList<CustomRule> existing, string mode, bool disabled, IReadOnlyCollection<string> domains, bool en)
    {
        static (Txt?, List<ImportItem>) Bad(string pl, string e) => (new(pl, e), []);
        JsonDocument doc; try { doc = JsonDocument.Parse(text); } catch (JsonException) { return Bad("To nie jest poprawny plik JSON.", "This is not a valid JSON file."); }
        using var _ = doc; var file = doc.RootElement;
        if (file.ValueKind != JsonValueKind.Object || !file.TryGetProperty("format", out var f) || f.ValueKind != JsonValueKind.String || f.GetString() != Format) return Bad("To nie jest plik z regułami ADMonitoring (brak pola format).", "This is not an ADMonitoring rules file (the format field is missing).");
        if (!file.TryGetProperty("version", out var v) || v.ValueKind != JsonValueKind.Number || !v.TryGetInt32(out var ver) || ver < 1) return Bad("Plik nie ma poprawnego numeru wersji.", "The file has no valid version number.");
        if (ver > Version) return Bad($"Plik ma format w wersji {ver}, a ten serwer zna najwyżej {Version}. Zaktualizuj ADMonitoring.", $"The file uses format version {ver}; this server knows up to {Version}. Update ADMonitoring.");
        if (!file.TryGetProperty("rules", out var list) || list.ValueKind != JsonValueKind.Array) return Bad("Plik nie ma listy reguł (pole rules).", "The file has no list of rules (the rules field).");
        if (list.GetArrayLength() is 0 or > MaxRules) return Bad($"Plik musi mieć od 1 do {MaxRules} reguł.", $"The file must have 1 to {MaxRules} rules.");

        var items = new List<ImportItem>(); var ids = new HashSet<string>(); var taken = new HashSet<string>(); var names = existing.Select(r => r.Name).ToHashSet(StringComparer.CurrentCultureIgnoreCase); var no = 0;
        foreach (var x in list.EnumerateArray())
        {
            no++; var name = x.ValueKind == JsonValueKind.Object && x.TryGetProperty("name", out var nm) && nm.ValueKind == JsonValueKind.String && nm.GetString()!.Trim() is { Length: > 0 } t ? t.Clip(120) : new Txt($"reguła nr {no}", $"rule no. {no}").For(en);
            void Error(Txt e) => items.Add(new(name, "error", "skip", null, null, e.For(en), []));
            RuleEntry entry;
            try { entry = x.Deserialize<RuleEntry>(Strict) ?? throw new JsonException(); }
            catch (JsonException ex) { Error(new($"Nieznane, powtórzone lub błędne pole: {ex.Path ?? "?"}. {Reason(ex)}", $"Unknown, repeated or invalid field: {ex.Path ?? "?"}. {Reason(ex)}")); continue; }
            if (entry.Id is { Length: > 0 } fid && !IdFormat().IsMatch(fid)) { Error(new("Błędne pole id: ma być c- i 10 znaków 0-9, a-f. Można je usunąć z pliku.", "Invalid id field: expected c- and 10 characters 0-9, a-f. It can be removed from the file.")); continue; }
            var id = string.IsNullOrEmpty(entry.Id) ? NewId() : entry.Id; var rule = entry.ToRule(id);
            if (CustomRules.Validate(rule) is { } err) { Error(err); continue; }
            if (!ids.Add(id)) { Error(new("To samo id ma wcześniejsza reguła w tym pliku.", "An earlier rule in this file has the same id.")); continue; }
            // najpierw id, potem nazwa; jedną istniejącą regułę może zastąpić tylko jedna z pliku
            var old = existing.FirstOrDefault(r => r.Id == id && !taken.Contains(r.Id)) ?? existing.FirstOrDefault(r => r.Name.Equals(rule.Name, StringComparison.CurrentCultureIgnoreCase) && !taken.Contains(r.Id));
            var warnings = Warnings(rule, domains).Select(w => w.For(en)).ToList();
            if (old is null)
            {
                // id należy do reguły zajętej już przez wcześniejszą pozycję z pliku: nie wolno jej nadpisać
                if (existing.Any(r => r.Id == id)) rule = rule with { Id = NewId() };
                names.Add(rule.Name); items.Add(new(rule.Name, "new", "add", rule with { Enabled = rule.Enabled && !disabled }, null, null, warnings)); continue;
            }
            taken.Add(old.Id);
            if (Same(rule, old)) { items.Add(new(rule.Name, "same", "skip", rule, old.Name, null, warnings)); continue; }
            rule = mode == "copy" ? rule with { Id = NewId(), Name = Free(rule.Name, names) } : rule with { Id = old.Id };
            items.Add(new(rule.Name, "differs", mode, rule with { Enabled = rule.Enabled && !disabled }, old.Name, null, warnings));
        }
        return (null, items);
    }

    /// <summary>Skrót pliku, opcji i wszystkich reguł w chwili podglądu. Zmiana czegokolwiek z nich wymaga nowego podglądu.</summary>
    public static string Token(IEnumerable<Setting> settings, string file, string mode, bool disabled) => Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(
        JsonSerializer.Serialize(new { file, mode, disabled, rules = settings.Where(s => s.Key.StartsWith(CustomRules.Prefix, StringComparison.Ordinal)).OrderBy(s => s.Key, StringComparer.Ordinal).Select(s => new { s.Key, s.Value, s.UpdatedAt }) }))));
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

    [GeneratedRegex("^c-[0-9a-f]{10}$")] private static partial Regex IdFormat();
    [GeneratedRegex("'[^']{1,60}'")] private static partial Regex Quoted();
}
