namespace ADMonitoring.Server;

/// <summary>Tekst w dwóch językach panelu.</summary>
public readonly record struct Txt(string Pl, string En)
{
    public string For(bool en) => en ? En : Pl;
    public static Txt operator +(Txt a, Txt b) => new(a.Pl + b.Pl, a.En + b.En);
    public static Txt operator +(Txt a, string b) => new(a.Pl + b, a.En + b);
    public static Txt operator +(string a, Txt b) => new(a + b.Pl, a + b.En);
    public static Txt Same(string s) => new(s, s);
}

public static class Lang
{
    /// <summary>Panel wysyła wybrany język w nagłówku X-Lang; pobieranie pliku (bez nagłówków) w parametrze lang.</summary>
    public static bool En(this HttpContext http) =>
        string.Equals(http.Request.Headers["X-Lang"], "en", StringComparison.OrdinalIgnoreCase) || string.Equals(http.Request.Query["lang"], "en", StringComparison.OrdinalIgnoreCase);

    public static IResult Error(this HttpContext http, int status, Txt message) => Results.Json(new { error = message.For(http.En()) }, statusCode: status);

    // komunikaty z bazy i z walidacji wniosków powstają po polsku; tu ich odpowiedniki
    private static readonly Dictionary<string, string> Known = new(StringComparer.Ordinal)
    {
        ["podaj uzasadnienie"] = "give a reason",
        ["wniosek nie czeka na decyzję"] = "the request is not awaiting a decision",
        ["wniosek musi zatwierdzić inny administrator"] = "the request must be approved by another administrator",
        ["okres musi mieć od 1 do 1200 miesięcy"] = "the period must be between 1 and 1200 months",
        ["archiwizacja musi następować przed usunięciem"] = "archiving must come before deletion",
        ["bieżącego miesiąca nie można usunąć"] = "the current month cannot be deleted",
    };
    public static string Translate(this HttpContext http, string pl)
    {
        if (!http.En()) return pl;
        var core = pl.StartsWith("ADMonitoring: ", StringComparison.Ordinal) ? pl[14..] : pl;
        return Known.TryGetValue(core, out var en) ? en : pl;
    }
}
