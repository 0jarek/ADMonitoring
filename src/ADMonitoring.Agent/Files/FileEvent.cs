using System.Globalization;
using System.Xml;

namespace ADMonitoring.Agent.Files;

/// <summary>Surowy event serwera plików: tylko pola potrzebne do złożenia operacji.</summary>
public sealed record FileEvent
{
    public int Id { get; init; }
    public DateTime Time { get; init; }
    public string Computer { get; init; } = "";
    public long RecordId { get; init; }
    public bool Success { get; init; } = true;
    public IReadOnlyDictionary<string, string> Data { get; init; } = new Dictionary<string, string>();

    private const ulong AuditFailure = 0x0010000000000000;
    private static readonly XmlReaderSettings Settings = new() { CheckCharacters = false, DtdProcessing = DtdProcessing.Prohibit, IgnoreWhitespace = false };

    /// <summary>Pole albo null, gdy puste lub „-”.</summary>
    public string? this[string name] => Data.TryGetValue(name, out var v) && v is not ("" or "-") ? v : null;
    public uint Mask => Hex(this["AccessMask"]);

    private static uint Hex(string? v) => v is null ? 0 : v.StartsWith("0x", StringComparison.OrdinalIgnoreCase) && uint.TryParse(v.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var n) ? n : 0;

    public static FileEvent Parse(string xml)
    {
        using var r = XmlReader.Create(new StringReader(xml), Settings);
        int id = 0; long record = 0; ulong keywords = 0; var time = default(DateTime); var computer = ""; var data = new Dictionary<string, string>(StringComparer.Ordinal); var any = 0;
        r.Read();
        while (!r.EOF)
        {
            if (r.NodeType != XmlNodeType.Element) { r.Read(); continue; }
            switch (r.LocalName)
            {
                case "EventID": id = int.Parse(r.ReadElementContentAsString(), CultureInfo.InvariantCulture); break;
                case "EventRecordID": record = long.Parse(r.ReadElementContentAsString(), CultureInfo.InvariantCulture); break;
                case "Computer": computer = r.ReadElementContentAsString(); break;
                case "Keywords": var k = r.ReadElementContentAsString(); if (k.StartsWith("0x", StringComparison.Ordinal)) ulong.TryParse(k.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out keywords); break;
                case "TimeCreated": time = DateTime.Parse(r.GetAttribute("SystemTime")!, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal); r.Read(); break;
                case "Data": var name = r.GetAttribute("Name") ?? $"Data{++any}"; data[name] = r.ReadElementContentAsString(); break;
                // opis z Windows (RenderedText) powtarza te same dane słowami
                case "RenderingInfo": r.Skip(); break;
                // 1102 trzyma wykonawcę w UserData, jako zwykłe elementy
                case "SubjectUserSid" or "SubjectUserName" or "SubjectDomainName" or "SubjectLogonId": var n = r.LocalName; data[n] = r.ReadElementContentAsString(); break;
                default: r.Read(); break;
            }
        }
        if (id == 0 || computer.Length == 0) throw new FormatException("to nie jest event Windows");
        return new() { Id = id, Time = time, Computer = computer, RecordId = record, Success = (keywords & AuditFailure) == 0, Data = data };
    }
}
