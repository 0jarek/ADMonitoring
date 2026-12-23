using System.Text.RegularExpressions;

namespace ADMonitoring.Core;

/// <summary>Na kogo opiewa certyfikat: nazwy z SAN (UPN, DNS, SID) i CN z nazwy podmiotu.</summary>
public sealed partial record CertNames(string[] Upns, string[] Dns, string[] Sids, string? Cn)
{
    [GeneratedRegex(@"S-1-5-21(-\d+){4}")] private static partial Regex SidPattern();
    [GeneratedRegex(@"(?:^|,\s*)CN=(""[^""]*""|(?:\\.|[^,])*)", RegexOptions.IgnoreCase)] private static partial Regex CnPattern();

    public string? Display => Upns.FirstOrDefault() ?? Dns.FirstOrDefault() ?? Sids.FirstOrDefault() ?? Cn;

    /// <summary>
    /// SAN przychodzi jako tekst w języku serwera CA („Principal Name=”, „DNS Name=”), dlatego rozpoznajemy wartości, a nie całe etykiety.
    /// Bez pola SAN (serwery bez aktualizacji) zostają nazwy, o które ktoś prosił w atrybutach wniosku: „SAN:upn=...&amp;dns=...”.
    /// </summary>
    public static CertNames Read(IReadOnlyDictionary<string, string> data)
    {
        var upn = new List<string>(); var dns = new List<string>();
        var known = data.TryGetValue("SubjectAlternativeName", out var san); if (san == "-") san = "";
        var asked = data.TryGetValue("Attributes", out var a) ? Attribute(a, "san") : null;
        foreach (var part in known ? san!.Split('\n') : (asked ?? "").Split('&'))
        {
            var i = part.IndexOf('='); if (i < 1) continue;
            var key = part[..i].Trim(); var v = part[(i + 1)..].Trim(); if (v.Length == 0) continue;
            if (key.Contains("DNS", StringComparison.OrdinalIgnoreCase)) dns.Add(v);
            // adres e-mail (RFC822) nie służy do logowania
            else if (v.Contains('@') && !key.Contains("822") && !key.Contains("mail", StringComparison.OrdinalIgnoreCase) && !key.Contains("URL", StringComparison.OrdinalIgnoreCase)) upn.Add(v);
        }
        var cn = data.TryGetValue("Subject", out var s) && CnPattern().Match(s) is { Success: true } m ? m.Groups[1].Value.Trim().Trim('"') : null;
        string[] U(IEnumerable<string> x) => [.. x.Distinct(StringComparer.OrdinalIgnoreCase)];
        return new(U(upn), U(dns), U(SidPattern().Matches(known ? san! : asked ?? "").Select(x => x.Value)), string.IsNullOrEmpty(cn) ? null : cn);
    }

    /// <summary>Wartość z atrybutów wniosku, po jednym „nazwa:wartość” w wierszu.</summary>
    public static string? Attribute(string attributes, string name) => attributes.Split('\n').Select(l => l.Trim())
        .Where(l => l.StartsWith(name + ":", StringComparison.OrdinalIgnoreCase)).Select(l => l[(name.Length + 1)..].Trim()).FirstOrDefault(l => l.Length > 0);

    public static string Serial(string s) => string.Concat(s.Where(char.IsAsciiHexDigit)).ToLowerInvariant().Clip(64);
}
