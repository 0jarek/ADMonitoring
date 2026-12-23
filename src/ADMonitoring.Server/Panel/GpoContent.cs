using System.Buffers.Binary;
using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using ADMonitoring.Core;

namespace ADMonitoring.Server;

/// <summary>D: treść pliku (tylko pliki z ustawieniami), H: SHA-256 oryginału, także wtedy, gdy z treści wycięto hasło.</summary>
public sealed record GpoFile(string P, string H, long S, byte[]? D);
public sealed record GpoSnapshot(string Id, DateTime Time, string Dn, string Name, string Reason, string AdVersion, string FileVersion, string Path, IReadOnlyList<GpoFile> Files);
/// <summary>Scope: machine, user albo pusty. Area: rodzaj ustawienia (registry, security, preferences, scripts, audit, software, files, gpo).</summary>
public sealed record GpoSetting(string Scope, string Area, string Name, string Value, bool Sensitive);
public sealed record GpoDiff(string Kind, string Scope, string Area, string Name, string? Before, string? After, bool Sensitive);
/// <summary>Bypass: pliki się zmieniły, a numer wersji w AD i GPT.INI nie, więc nie zrobił tego edytor zasad.</summary>
public sealed record GpoChange(string Id, DateTime Time, DateTime? Since, string Reason, bool Bypass, IReadOnlyList<GpoDiff> Diffs);

/// <summary>Składa treść GPO z eventów 9101 (deploy/gpo-tresc.ps1), rozkłada pliki SYSVOL na ustawienia i porównuje kolejne wersje.</summary>
public static partial class GpoContent
{
    public const int EventId = 9101;
    private const int MaxJson = 40 << 20;
    private sealed record Payload(string? Path, List<PayloadFile>? Files);
    private sealed record PayloadFile(string P, string H, long S, string? D);

    /// <summary>Od najstarszej. Niepełne i uszkodzone wersje są pomijane.</summary>
    public static IReadOnlyList<GpoSnapshot> Snapshots(IEnumerable<EventFull> parts)
    {
        var r = new List<GpoSnapshot>();
        foreach (var g in parts.Where(e => e.CorrelationId is not null).GroupBy(e => (e.CorrelationId, e.Computer)))
        {
            var d = g.Select(e => (e.Time, V: JsonSerializer.Deserialize<Dictionary<string, string>>(e.Data, Json.Options) ?? [])).Select(x => (x.Time, F: Enumerable.Range(0, 10).Select(i => x.V.GetValueOrDefault("Data" + i, "")).ToArray()))
                .Where(x => int.TryParse(x.F[2], out _)).DistinctBy(x => x.F[2]).OrderBy(x => int.Parse(x.F[2], CultureInfo.InvariantCulture)).ToList();
            if (d.Count == 0 || d[0].F[3] != d.Count.ToString(CultureInfo.InvariantCulture)) continue;
            try
            {
                using var z = new GZipStream(new MemoryStream(Convert.FromBase64String(string.Concat(d.Select(x => x.F[9])))), CompressionMode.Decompress); using var m = new MemoryStream(); var b = new byte[81920]; int n;
                while ((n = z.Read(b)) > 0) { if (m.Length + n > MaxJson) throw new InvalidDataException("za duża treść GPO"); m.Write(b, 0, n); }
                var p = JsonSerializer.Deserialize<Payload>(m.GetBuffer().AsSpan(0, (int)m.Length), Json.Options)!; var f = d[0].F;
                r.Add(new(f[1], d.Max(x => x.Time), f[4], f[5], f[6], f[7], f[8], p.Path ?? "", [.. (p.Files ?? []).Select(x => new GpoFile(x.P, x.H, x.S, x.D is null ? null : Convert.FromBase64String(x.D)))]));
            }
            catch (Exception ex) when (ex is FormatException or InvalidDataException or JsonException) { }
        }
        return [.. r.OrderBy(s => s.Time)];
    }

    /// <summary>Kolejne zmiany, od najnowszej. Pierwsza znana wersja jest punktem odniesienia, chyba że GPO powstało już w trakcie zbierania.</summary>
    public static IReadOnlyList<GpoChange> Changes(IReadOnlyList<GpoSnapshot> all)
    {
        var r = new List<GpoChange>();
        for (var i = 0; i < all.Count; i++)
        {
            var b = all[i]; var a = i > 0 ? all[i - 1] : null; if (a is null && b.Reason != "new") continue;
            var diffs = Diff(a, b); if (diffs.Count == 0) continue;
            var same = a is not null && b.Reason != "deleted" && a.AdVersion == b.AdVersion && a.FileVersion == b.FileVersion;
            r.Add(new(b.Id, b.Time, a?.Time, b.Reason, same, diffs));
        }
        r.Reverse(); return r;
    }

    public static IReadOnlyList<GpoDiff> Diff(GpoSnapshot? a, GpoSnapshot b)
    {
        var before = Index(a is null ? [] : Settings(a)); var after = Index(Settings(b)); var r = new List<GpoDiff>();
        foreach (var (k, x) in before) if (!after.TryGetValue(k, out var y)) r.Add(new("removed", x.Scope, x.Area, x.Name, x.Value, null, x.Sensitive)); else if (x.Value != y.Value) r.Add(new("changed", y.Scope, y.Area, y.Name, x.Value, y.Value, x.Sensitive || y.Sensitive));
        foreach (var (k, y) in after) if (!before.ContainsKey(k)) r.Add(new("added", y.Scope, y.Area, y.Name, null, y.Value, y.Sensitive));
        // plik z ustawieniami zmienił się, a ustawienia wyglądają tak samo: hasło w preferencjach albo coś, czego nie rozkładamy
        if (a is not null)
        {
            var old = a.Files.ToDictionary(f => f.P.ToLowerInvariant());
            foreach (var f in b.Files.Where(f => f.D is not null && !f.P.Equals("GPT.INI", StringComparison.OrdinalIgnoreCase)))
                if (old.TryGetValue(f.P.ToLowerInvariant(), out var o) && o.H != f.H && Of(f).Select(s => (s.Name, s.Value)).SequenceEqual(Of(o).Select(s => (s.Name, s.Value))))
                    r.Add(new("changed", Scope(f.P), "files", f.P, Short(o), Short(f) , f.P.EndsWith(".xml", StringComparison.OrdinalIgnoreCase)));
        }
        return [.. r.OrderByDescending(x => x.Sensitive).ThenBy(x => x.Area).ThenBy(x => x.Name, StringComparer.OrdinalIgnoreCase)];
    }
    private static Dictionary<string, GpoSetting> Index(IEnumerable<GpoSetting> s)
    {
        var d = new Dictionary<string, GpoSetting>(StringComparer.OrdinalIgnoreCase);
        foreach (var x in s) { var k = $"{x.Scope}|{x.Area}|{x.Name}"; for (var n = 2; !d.TryAdd(k, x); n++) k = $"{x.Scope}|{x.Area}|{x.Name}|{n}"; }
        return d;
    }

    public static IReadOnlyList<GpoSetting> Settings(GpoSnapshot s)
    {
        var r = new List<GpoSetting>(); var guid = NameResolver.GpoId(s.Dn);
        if (s.Name.Length > 0 && s.Reason != "deleted") r.Add(new("", "gpo", "displayName", s.Name, false));
        // ścieżka plików poza SYSVOL tej domeny to znany sposób na podstawienie własnych ustawień
        if (s.Path.Length > 0) r.Add(new("", "gpo", "gPCFileSysPath", s.Path, guid is null || !SysvolPath().IsMatch(s.Path) || !s.Path.EndsWith(guid, StringComparison.OrdinalIgnoreCase)));
        foreach (var f in s.Files) r.AddRange(Of(f));
        return r;
    }

    private static string Scope(string p) => p.StartsWith("machine\\", StringComparison.OrdinalIgnoreCase) ? "machine" : p.StartsWith("user\\", StringComparison.OrdinalIgnoreCase) ? "user" : "";
    private static string Short(GpoFile f) => $"{f.S} B, SHA-256 {f.H.Clip(16)}";

    private static List<GpoSetting> Of(GpoFile f)
    {
        var scope = Scope(f.P); var name = f.P.ToLowerInvariant();
        if (name == "gpt.ini") return [];
        if (f.D is not null)
            try
            {
                if (name.EndsWith("registry.pol")) return Registry(f.D, scope);
                if (name.EndsWith("gpttmpl.inf")) return Security(Text(f.D), scope);
                if (name.EndsWith("scripts.ini")) return Scripts(Text(f.D), scope, name.EndsWith("psscripts.ini"));
                if (name.EndsWith("audit.csv")) return Audit(Text(f.D), scope);
                if (name.EndsWith(".xml") && name.Contains("\\preferences\\")) return Preferences(f, scope);
                if (name.EndsWith(".ini")) return [.. Ini(Text(f.D)).Select(x => new GpoSetting(scope, "files", $"{Path.GetFileName(f.P.Replace('\\', '/'))} [{x.Section}] {x.Key}", x.Value, false))];
            }
            catch (Exception ex) when (ex is FormatException or XmlException or InvalidDataException or ArgumentException) { }
        // skrypty, instalatory i wszystko, czego nie umiemy rozłożyć: widać, że plik się zmienił
        var software = name.EndsWith(".aas"); var script = name.Contains("\\scripts\\");
        return [new(scope, software ? "software" : script ? "scripts" : "files", f.P, Short(f), software || script || Executable().IsMatch(name))];
    }

    private static string Text(byte[] b) => b is [0xFF, 0xFE, ..] ? Encoding.Unicode.GetString(b, 2, b.Length - 2) : b is [0xEF, 0xBB, 0xBF, ..] ? Encoding.UTF8.GetString(b, 3, b.Length - 3) : b.Length > 3 && b[1] == 0 && b[3] == 0 ? Encoding.Unicode.GetString(b) : Encoding.UTF8.GetString(b);
    private static IEnumerable<(string Section, string Key, string Value)> Ini(string text)
    {
        var section = "";
        foreach (var raw in text.Split('\n'))
        {
            var l = raw.Trim(); if (l.Length == 0 || l[0] == ';') continue;
            if (l[0] == '[' && l[^1] == ']') { section = l[1..^1]; continue; }
            var i = l.IndexOf('='); yield return i < 0 ? (section, l.Split(',')[0].Trim('"'), l) : (section, l[..i].Trim(), l[(i + 1)..].Trim());
        }
    }

    /// <summary>PReg: nagłówek i rekordy [klucz;wartość;typ;rozmiar;dane] w UTF-16.</summary>
    private static List<GpoSetting> Registry(byte[] b, string scope)
    {
        if (b.Length < 8 || BinaryPrimitives.ReadUInt32LittleEndian(b) != 0x67655250) throw new InvalidDataException("to nie jest Registry.pol");
        var r = new List<GpoSetting>(); var i = 8;
        void Expect(char c) { if (i + 2 > b.Length || BitConverter.ToChar(b, i) != c) throw new InvalidDataException("uszkodzony Registry.pol"); i += 2; }
        string Str() { var s = i; while (i + 2 <= b.Length && (b[i] | b[i + 1]) != 0) i += 2; if (i + 2 > b.Length) throw new InvalidDataException("uszkodzony Registry.pol"); var t = Encoding.Unicode.GetString(b, s, i - s); i += 2; return t; }
        uint Num() { if (i + 4 > b.Length) throw new InvalidDataException("uszkodzony Registry.pol"); var v = BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(i)); i += 4; return v; }
        while (i < b.Length)
        {
            Expect('['); var key = Str(); Expect(';'); var value = Str(); Expect(';'); var type = Num(); Expect(';'); var size = Num(); Expect(';');
            if (size > b.Length - i) throw new InvalidDataException("uszkodzony Registry.pol"); var data = b.AsSpan(i, (int)size); i += (int)size; Expect(']');
            var text = type switch
            {
                1 or 2 => Encoding.Unicode.GetString(data).TrimEnd('\0'), 7 => string.Join(" | ", Encoding.Unicode.GetString(data).Split('\0', StringSplitOptions.RemoveEmptyEntries)),
                4 when size == 4 => BinaryPrimitives.ReadUInt32LittleEndian(data).ToString(CultureInfo.InvariantCulture), 11 when size == 8 => BinaryPrimitives.ReadUInt64LittleEndian(data).ToString(CultureInfo.InvariantCulture),
                _ => size == 0 ? "" : Convert.ToHexStringLower(data[..Math.Min(data.Length, 64)]) + (size > 64 ? "…" : ""),
            };
            r.Add(new(scope, "registry", value.Length == 0 ? key : $"{key}\\{value}", text, SensitiveKey().IsMatch($"{key}\\{value}")));
        }
        return r;
    }

    private static List<GpoSetting> Security(string text, string scope) =>
        [.. Ini(text).Where(x => x.Section is not ("Unicode" or "Version")).Select(x => new GpoSetting(scope, "security", $"{x.Section}: {x.Key}", x.Section is "Privilege Rights" or "Group Membership" ? string.Join(", ", x.Value.Split(',').Select(v => v.Trim().TrimStart('*')).Order(StringComparer.OrdinalIgnoreCase)) : x.Value,
            x.Section is "Privilege Rights" or "Group Membership" or "Service General Setting" or "File Security" or "Registry Keys" or "Event Audit" || SensitiveKey().IsMatch(x.Key)))];

    private static List<GpoSetting> Scripts(string text, string scope, bool ps)
    {
        var all = Ini(text).ToList(); var r = new List<GpoSetting>();
        foreach (var c in all.Where(x => x.Key.EndsWith("CmdLine", StringComparison.OrdinalIgnoreCase)))
        {
            var no = c.Key[..^7]; var arg = all.FirstOrDefault(x => x.Section == c.Section && x.Key.Equals(no + "Parameters", StringComparison.OrdinalIgnoreCase)).Value;
            r.Add(new(scope, "scripts", $"{c.Section}{(ps ? " (PowerShell)" : "")} {int.TryParse(no, out var n) switch { true => n + 1, _ => 0 }}", $"{c.Value} {arg}".Trim(), true));
        }
        return r;
    }

    private static List<GpoSetting> Audit(string text, string scope) =>
        [.. text.Split('\n').Skip(1).Select(l => l.Trim().Split(',')).Where(c => c.Length >= 5 && c[2].Length > 0).Select(c => new GpoSetting(scope, "audit", c[2], c[4].Length > 0 ? c[4] : c[^1], true))];

    private static List<GpoSetting> Preferences(GpoFile f, string scope)
    {
        using var x = XmlReader.Create(new MemoryStream(f.D!), new() { DtdProcessing = DtdProcessing.Prohibit, CheckCharacters = false }); var root = XElement.Load(x); var kind = root.Name.LocalName;
        var hot = kind is "ScheduledTasks" or "Groups" or "NTServices" or "Files" or "Registry" or "RegistrySettings" or "DataSources" or "EnvironmentVariables" or "Shortcuts";
        var r = new List<GpoSetting>();
        foreach (var e in root.DescendantsAndSelf().Where(e => e.Element("Properties") is not null))
        {
            var p = e.Element("Properties")!; var name = (string?)e.Attribute("name") ?? e.Name.LocalName;
            var parts = p.Attributes().Where(a => a.Value.Length > 0).Select(a => $"{a.Name.LocalName}={a.Value}").ToList();
            foreach (var c in p.Descendants().Where(c => !c.HasElements && (c.Value.Length > 0 || c.HasAttributes))) parts.Add($"{c.Name.LocalName}={(c.Value.Length > 0 ? c.Value : string.Join(' ', c.Attributes().Select(a => $"{a.Name.LocalName}:{a.Value}")))}");
            if (e.Element("Filters") is { HasElements: true } t) parts.Add("Filters=" + string.Join(" ", t.Descendants().Select(c => $"{c.Name.LocalName}({string.Join(' ', c.Attributes().Where(a => a.Value.Length > 0).Select(a => $"{a.Name.LocalName}:{a.Value}"))})")));
            if ((string?)e.Attribute("disabled") == "1") parts.Add("disabled=1");
            r.Add(new(scope, "preferences", $"{kind}: {name}", string.Join("; ", parts), hot && (kind is not ("Registry" or "RegistrySettings") || SensitiveKey().IsMatch(string.Join('\\', (string?)p.Attribute("key"), (string?)p.Attribute("name"))))));
        }
        return r;
    }

    /// <summary>Zdarzenie do kopiowania i podglądu bez zakodowanej treści; w kopii zanonimizowanej także bez nazwy i DN.</summary>
    public static string StripXml(string xml, bool all) => all ? DataField().Replace(xml, m => LettersOnly().IsMatch(m.Groups[1].Value) ? "<Data>***</Data>" : m.Value) : xml;
    public static string StripData(string json)
    {
        var d = JsonSerializer.Deserialize<Dictionary<string, string>>(json, Json.Options) ?? []; d.Remove("Data9"); return JsonSerializer.Serialize(d, Json.Options);
    }

    [GeneratedRegex(@"<Data>([^<]*)</Data>")] private static partial Regex DataField();
    [GeneratedRegex(@"\p{L}")] private static partial Regex LettersOnly();
    [GeneratedRegex(@"^\\\\[^\\]+\\sysvol\\[^\\]+\\Policies\\", RegexOptions.IgnoreCase)] private static partial Regex SysvolPath();
    [GeneratedRegex(@"\.(exe|dll|msi|msp|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|scr|com)$")] private static partial Regex Executable();
    [GeneratedRegex(@"\\CurrentVersion\\(Run|RunOnce|RunServices|RunOnceEx|Policies\\Explorer\\Run|Winlogon|Image File Execution Options|Windows\\(AppInit_DLLs|LoadAppInit_DLLs))(\\|$)|Windows Defender|WindowsFirewall|\\Control\\Lsa|\\Policies\\System\\|Installer\\AlwaysInstallElevated|EventLog|EventForwarding|PowerShell\\|\\WDigest|\\Services\\|DeviceGuard|SrpV2|Safer\\|WindowsUpdate\\(WUServer|WUStatusServer)|Netlogon|CredSSP|CredentialsDelegation|WinRM|Terminal Services\\(fDenyTSConnections|Shadow)|NetworkProvider\\HardenedPaths|RestrictAnonymous|LmCompatibilityLevel|LAPS|AdmPwd", RegexOptions.IgnoreCase)] private static partial Regex SensitiveKey();
}
