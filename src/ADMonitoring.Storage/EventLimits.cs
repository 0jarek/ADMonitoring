using ADMonitoring.Core;

namespace ADMonitoring.Storage;

/// <summary>
/// Jeden dziwny event nie może zatrzymać całej paczki. Za długie teksty są przycinane do długości kolumn, a event z czasem
/// spoza zakresu partycji dostaje czas odbioru. Oryginał zawsze zostaje w data i xml.
/// </summary>
public static class EventLimits
{
    public const string OriginalTime = "ADMonitoring.OriginalTime";
    private static readonly DateTime Oldest = new(2000, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    /// <summary>Długości kolumn tekstowych, wspólne dla obu silników. W PostgreSQL klucz indeksu ma limit ok. 2700 bajtów.</summary>
    public static readonly IReadOnlyDictionary<string, int> Length = new Dictionary<string, int>
    {
        ["computer"] = 255, ["channel"] = 128, ["domain"] = 255, ["provider"] = 256, ["category"] = 64, ["action"] = 64, ["actor_sid"] = 190, ["actor_sid_source"] = 16, ["actor_name"] = 256, ["actor_domain"] = 256,
        ["actor_logon_id"] = 64, ["target_sid"] = 190, ["target_name"] = 256, ["target_domain"] = 256, ["member_sid"] = 190, ["member_name"] = 4000, ["object_dn"] = 4000, ["object_class"] = 256, ["object_guid"] = 64,
        ["attribute"] = 256, ["value_change"] = 64, ["correlation_id"] = 64, ["source_ip"] = 64, ["source_host"] = 256, ["status"] = 64,
    };

    public static object? Clip(string column, object? value) => value is string s && Length.TryGetValue(column, out var n) ? s.Clip(n) : value;

    /// <summary>
    /// Zegar źródła bywa zepsuty (rok 1980 albo 2099). Czas odbioru zaokrąglamy do godziny, żeby ponowiona paczka trafiła
    /// w ten sam klucz i nie zrobiła dubla.
    /// </summary>
    public static IReadOnlyList<AuditEvent> Fit(IReadOnlyList<AuditEvent> events, DateTime now)
    {
        bool Bad(AuditEvent e) => e.Time < Oldest || e.Time > now.AddDays(1);
        if (!events.Any(Bad)) return events;
        var hour = new DateTime(now.Year, now.Month, now.Day, now.Hour, 0, 0, DateTimeKind.Utc);
        return [.. events.Select(e => Bad(e) ? e with { Time = hour, Data = new(e.Data) { [OriginalTime] = e.Time.ToString("O") } } : e)];
    }
}
