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
}
