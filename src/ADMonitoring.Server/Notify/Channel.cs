using System.Net.Mail;
using System.Text.Json;
using System.Text.RegularExpressions;
using ADMonitoring.Core;
using Microsoft.AspNetCore.DataProtection;

namespace ADMonitoring.Server;

/// <summary>Dokąd i o jakich alertach powiadamiać. Hasło, adres webhooka i klucz podpisu leżą w bazie tylko zaszyfrowane kluczem panelu.</summary>
public sealed record NotifyChannel
{
    public string Id { get; init; } = "";
    public string Name { get; init; } = "";
    public string Type { get; init; } = "email";
    public bool Enabled { get; init; } = true;
    public string MinSeverity { get; init; } = "high";
    /// <summary>Puste = wszystkie.</summary>
    public string[] Rules { get; init; } = [];
    public string[] Domains { get; init; } = [];
    public string Language { get; init; } = "pl";
    /// <summary>Alerty sprzed tej chwili nie są wysyłane; zapis kanału ustawia ją na teraz.</summary>
    public DateTime Since { get; init; }

    // e-mail i syslog
    public string Host { get; init; } = "";
    public int Port { get; init; }
    /// <summary>e-mail: starttls albo none; syslog: tls, tcp albo udp.</summary>
    public string Transport { get; init; } = "";
    /// <summary>none, password albo service (konto usługi panelu).</summary>
    public string Auth { get; init; } = "none";
    public string? User { get; init; }
    public string? From { get; init; }
    public string[] To { get; init; } = [];
    /// <summary>webhook: generic, teams albo slack; syslog: rfc5424 albo cef.</summary>
    public string Format { get; init; } = "";

    public string? PasswordCipher { get; init; }
    public string? UrlCipher { get; init; }
    public string? KeyCipher { get; init; }
}

/// <summary>To, co przychodzi z panelu: sekrety jawnie, puste = bez zmian.</summary>
public sealed record ChannelInput(NotifyChannel Channel, string? Password, string? Url, string? Key);

/// <summary>Kanał z odszyfrowanymi sekretami, tylko w pamięci na czas wysyłki.</summary>
public sealed record ReadyChannel(NotifyChannel C, string? Password, Uri? Url, string? Key);

public sealed partial class NotifyChannels(IPanelStore store, IDataProtectionProvider dp)
{
    public const string Prefix = "notify.";
    private readonly IDataProtector _p = dp.CreateProtector("ADMonitoring.Notify");
    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")] private static partial Regex HostName();

    public static readonly string[] Severities = ["low", "medium", "high", "critical"];
    public static string[] From(string min) => Severities[Math.Max(0, Array.IndexOf(Severities, min))..];

    public async Task<IReadOnlyList<NotifyChannel>> AllAsync(CancellationToken ct) =>
        [.. (await store.SettingsAsync(ct)).Where(s => s.Key.StartsWith(Prefix, StringComparison.Ordinal)).Select(s => Parse(s.Value)).OfType<NotifyChannel>().OrderBy(c => c.Name)];
    private static NotifyChannel? Parse(string json) { try { return JsonSerializer.Deserialize<NotifyChannel>(json, Json.Options); } catch (JsonException) { return null; } }

    public Task SaveAsync(NotifyChannel c, string by, CancellationToken ct) => store.SetSettingAsync(new(Prefix + c.Id, JsonSerializer.Serialize(c, Json.Options), by, DateTime.UtcNow), ct);
    public Task DeleteAsync(string id, string by, CancellationToken ct) => store.SetSettingAsync(new(Prefix + id, "null", by, DateTime.UtcNow), ct);

    public ReadyChannel Open(NotifyChannel c)
    {
        try { return new(c, c.PasswordCipher is null ? null : _p.Unprotect(c.PasswordCipher), c.UrlCipher is null ? null : new Uri(_p.Unprotect(c.UrlCipher)), c.KeyCipher is null ? null : _p.Unprotect(c.KeyCipher)); }
        catch (System.Security.Cryptography.CryptographicException) { throw new InvalidOperationException("klucze panelu się zmieniły; wpisz ponownie hasło albo adres kanału"); }
    }

    /// <summary>Adres webhooka bez części, która zwykle jest sekretem.</summary>
    public string? UrlHint(NotifyChannel c) { try { return Open(c).Url is { } u ? $"{u.Scheme}://{u.Authority}/…" : null; } catch (InvalidOperationException) { return null; } }

    /// <summary>Sprawdza i szyfruje sekrety. Zapisany sekret zostaje tylko przy tym samym celu, inaczej dałoby się go wysłać na obcy serwer.</summary>
    public (NotifyChannel? Channel, Txt? Error) Merge(ChannelInput i, NotifyChannel? old)
    {
        var c = i.Channel;
        if (string.IsNullOrWhiteSpace(c.Name) || c.Name.Length > 100) return (null, new("Podaj nazwę, najwyżej 100 znaków.", "Enter a name, up to 100 characters."));
        if (!Severities.Contains(c.MinSeverity) || c.Language is not ("pl" or "en") || c.Rules.Length > 200 || c.Domains.Length > 200) return (null, new("Błędne ustawienia kanału.", "Invalid channel settings."));
        c = c with { Name = c.Name.Trim(), Host = c.Host.Trim(), PasswordCipher = null, UrlCipher = null, KeyCipher = null, User = string.IsNullOrWhiteSpace(c.User) ? null : c.User.Trim() };
        var same = old is not null && old.Type == c.Type;
        if (c.Type is "email" or "syslog")
        {
            if (!HostName().IsMatch(c.Host) || c.Port is < 1 or > 65535) return (null, new("Podaj nazwę serwera i port.", "Enter a server name and port."));
        }
        switch (c.Type)
        {
            case "email":
                if (c.Transport is not ("starttls" or "none") || c.Auth is not ("none" or "password" or "service")) return (null, new("Błędne ustawienia kanału.", "Invalid channel settings."));
                if (!Mail(c.From) || c.To.Length is 0 or > 50 || !c.To.All(Mail)) return (null, new("Podaj poprawny adres nadawcy i od 1 do 50 odbiorców.", "Enter a valid sender address and 1 to 50 recipients."));
                if (c.Auth == "password")
                {
                    if (c.Transport == "none") return (null, new("Logowanie hasłem wymaga szyfrowania STARTTLS.", "Signing in with a password requires STARTTLS encryption."));
                    if (c.User is null) return (null, new("Podaj login.", "Enter a user name."));
                    var keep = same && old!.Host.Equals(c.Host, StringComparison.OrdinalIgnoreCase) && old.Port == c.Port && old.User == c.User ? old.PasswordCipher : null;
                    c = c with { PasswordCipher = string.IsNullOrEmpty(i.Password) ? keep : _p.Protect(i.Password) };
                    if (c.PasswordCipher is null) return (null, new("Podaj hasło. Po zmianie serwera lub loginu trzeba je wpisać ponownie.", "Enter the password. It must be entered again after changing the server or user name."));
                }
                break;
            case "webhook":
                if (c.Format is not ("generic" or "teams" or "slack")) return (null, new("Błędne ustawienia kanału.", "Invalid channel settings."));
                if (!string.IsNullOrWhiteSpace(i.Url))
                {
                    if (!Uri.TryCreate(i.Url.Trim(), UriKind.Absolute, out var u) || u.Scheme != "https" || u.UserInfo.Length > 0 || i.Url.Length > 2000) return (null, new("Adres webhooka musi zaczynać się od https://.", "The webhook address must start with https://."));
                    c = c with { UrlCipher = _p.Protect(u.AbsoluteUri) };
                }
                else c = c with { UrlCipher = same ? old!.UrlCipher : null };
                if (c.UrlCipher is null) return (null, new("Podaj adres webhooka.", "Enter the webhook address."));
                // klucz podpisu niczego nie zdradza odbiorcy, ale nowy adres to nowy odbiorca, więc klucz też trzeba podać od nowa
                c = c with { KeyCipher = !string.IsNullOrEmpty(i.Key) ? _p.Protect(i.Key) : same && string.IsNullOrWhiteSpace(i.Url) ? old!.KeyCipher : null };
                break;
            case "syslog":
                if (c.Transport is not ("tls" or "tcp" or "udp") || c.Format is not ("rfc5424" or "cef")) return (null, new("Błędne ustawienia kanału.", "Invalid channel settings."));
                break;
            default: return (null, new("Nieznany rodzaj kanału.", "Unknown channel type."));
        }
        return (c, null);
    }
    private static bool Mail(string? a) => a is { Length: > 2 and <= 254 } && MailAddress.TryCreate(a, out var m) && m.Address == a.Trim() && !a.Any(char.IsControl);
}
