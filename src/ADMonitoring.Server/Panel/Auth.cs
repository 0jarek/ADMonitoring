using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Claims;
using System.Security.Principal;
using ADMonitoring.Core;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.Negotiate;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Win32.SafeHandles;

namespace ADMonitoring.Server;

public sealed record LoginRequest(string User, string Password);

public static class Auth
{
    public const string Cookie = CookieAuthenticationDefaults.AuthenticationScheme;
    private const string Item = "admon.access";

    public static void AddPanelAuth(this IServiceCollection s, PanelOptions o)
    {
        Directory.CreateDirectory(o.KeysDir);
        var dp = s.AddDataProtection().SetApplicationName("ADMonitoring").PersistKeysToFileSystem(new DirectoryInfo(o.KeysDir));
        if (OperatingSystem.IsWindows()) dp.ProtectKeysWithDpapi(protectToLocalMachine: true);
        s.AddAuthentication(Cookie).AddCookie(Cookie, c =>
        {
            c.Cookie.Name = "__Host-ADMonitoring"; c.Cookie.HttpOnly = true; c.Cookie.SecurePolicy = CookieSecurePolicy.Always; c.Cookie.SameSite = SameSiteMode.Strict; c.Cookie.Path = "/";
            c.ExpireTimeSpan = TimeSpan.FromMinutes(o.IdleMinutes); c.SlidingExpiration = true;
            c.Events.OnRedirectToLogin = x => { x.Response.StatusCode = 401; return Task.CompletedTask; };
            c.Events.OnRedirectToAccessDenied = x => { x.Response.StatusCode = 403; return Task.CompletedTask; };
            c.Events.OnValidatePrincipal = async x =>
            {
                // przy każdym żądaniu: wylogowanie, limit czasu sesji i aktualne prawa (z krótkim buforem)
                var start = DateTime.Parse(x.Principal!.FindFirstValue("start")!, null, System.Globalization.DateTimeStyles.RoundtripKind);
                var ended = x.Principal!.FindFirstValue("session") is not { } id || x.HttpContext.RequestServices.GetRequiredService<EndedSessions>().Contains(id);
                var access = ended || DateTime.UtcNow - start > TimeSpan.FromHours(o.SessionHours) ? null
                    : await x.HttpContext.RequestServices.GetRequiredService<AccessService>().ForSidAsync(x.Principal!.FindFirstValue("sid")!, x.HttpContext.RequestAborted);
                if (access is null) { x.RejectPrincipal(); await x.HttpContext.SignOutAsync(Cookie); return; }
                x.HttpContext.Items[Item] = access;
            };
        }).AddNegotiate();
        s.AddAuthorizationBuilder().SetFallbackPolicy(null);
        s.AddSingleton<LoginThrottle>(); s.AddSingleton(new EndedSessions(o.KeysDir, TimeSpan.FromHours(o.SessionHours)));
    }

    public static UserAccess Access(this HttpContext c) => (UserAccess)c.Items[Item]!;
    public static string? Ip(this HttpContext c) => c.Connection.RemoteIpAddress is { } a ? (a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a).ToString() : null;

    public static void MapAuth(this WebApplication app)
    {
        // SSO: przeglądarka w domenie wysyła bilet Kerberos
        app.MapGet("/api/auth/sso", async (HttpContext http, AccessService access, IPanelStore store) =>
        {
            var r = await http.AuthenticateAsync(NegotiateDefaults.AuthenticationScheme);
            if (!r.Succeeded) return Results.Challenge(null, [NegotiateDefaults.AuthenticationScheme]);
            if (r.Principal.Identity is not WindowsIdentity { AuthenticationType: "Kerberos", User: { } sid } w)
            {
                await store.AuditAsync(null, r.Principal.Identity?.Name ?? "?", http.Ip(), "login_denied", "SSO: wymagany Kerberos", default);
                return http.Error(403, new("SSO wymaga Kerberosa.", "SSO requires Kerberos."));
            }
            return await SignIn(http, access, store, sid.Value, w.Name, "SSO");
        });

        app.MapPost("/api/auth/login", async (LoginRequest q, HttpContext http, AccessService access, IPanelStore store, LoginThrottle throttle, AccessOptions o) =>
        {
            var user = (q.User ?? "").Trim(); var ip = http.Ip() ?? "?";
            if (user.Length is 0 or > 256 || string.IsNullOrEmpty(q.Password) || q.Password.Length > 256) return http.Error(400, new("Podaj nazwę i hasło.", "Enter user name and password."));
            if (!throttle.TryBegin(user, ip)) { await store.AuditAsync(null, user, ip, "login_throttled", "zbyt wiele prób", default); return http.Error(429, new("Zbyt wiele nieudanych prób. Spróbuj za 15 minut.", "Too many failed attempts. Try again in 15 minutes."));  }
            var sid = OperatingSystem.IsWindows() ? await Task.Run(() => PasswordLogon.Validate(user, q.Password, o)) : null;
            if (sid is null) { await store.AuditAsync(null, user, ip, "login_failed", "formularz: błędna nazwa lub hasło", default); return http.Error(401, new("Błędna nazwa użytkownika lub hasło.", "Wrong user name or password.")); }
            throttle.Succeeded(user, ip);
            return await SignIn(http, access, store, sid, user, "formularz");
        });

        app.MapPost("/api/auth/logout", async (HttpContext http, IPanelStore store, EndedSessions ended) =>
        {
            if (http.User.FindFirstValue("session") is { } id) ended.Add(id);
            if (http.Items[Item] is UserAccess a) await store.AuditAsync(a.Sid, a.Name, http.Ip(), "logout", "", default);
            await http.SignOutAsync(Cookie); return Results.NoContent();
        });
    }

    private static async Task<IResult> SignIn(HttpContext http, AccessService access, IPanelStore store, string sid, string name, string method)
    {
        var a = await access.ForSidAsync(sid, default);
        if (a is null) { await store.AuditAsync(sid, name, http.Ip(), "login_denied", $"{method}: brak dostępu (grupa lub konto wyłączone)", default); return http.Error(403, new("To konto nie ma dostępu do panelu.", "This account has no access to the panel.")); }
        var id = new ClaimsIdentity([new("sid", sid), new(ClaimTypes.Name, a.Name), new("start", DateTime.UtcNow.ToString("o")), new("session", Guid.NewGuid().ToString("N"))], Cookie);
        await http.SignInAsync(Cookie, new ClaimsPrincipal(id));
        await store.AuditAsync(sid, a.Name, http.Ip(), "login", method, default);
        return Results.Ok(new { a.Name });
    }
}

/// <summary>Hamuje zgadywanie haseł, zanim zablokuje się konto w AD: 5 błędów na konto lub 20 na adres w 15 minut.</summary>
public sealed class LoginThrottle
{
    private static readonly TimeSpan Window = TimeSpan.FromMinutes(15);
    private readonly Dictionary<string, Queue<DateTime>> _f = new(StringComparer.OrdinalIgnoreCase);
    private static string Norm(string u) { var b = u.IndexOf('\\'); if (b >= 0) u = u[(b + 1)..]; var a = u.IndexOf('@'); return "u:" + (a > 0 ? u[..a] : u); }
    private readonly Lock _gate = new();
    private int Count(string k, DateTime now) { if (!_f.TryGetValue(k, out var q)) return 0; while (q.Count > 0 && q.Peek() < now - Window) q.Dequeue(); if (q.Count == 0) _f.Remove(k); return q.Count; }
    private void Add(string k, DateTime now) { if (!_f.TryGetValue(k, out var q)) _f[k] = q = new(); q.Enqueue(now); }

    /// <summary>Liczy próbę od razu, przed sprawdzeniem hasła: inaczej wiele równoległych żądań przeszłoby, zanim policzy się pierwszy błąd.</summary>
    public bool TryBegin(string user, string ip)
    {
        lock (_gate)
        {
            var now = DateTime.UtcNow; if (_f.Count > 10_000) foreach (var k in _f.Keys.ToList()) Count(k, now);
            if (Count(Norm(user), now) >= 5 || Count("i:" + ip, now) >= 20) return false;
            Add(Norm(user), now); Add("i:" + ip, now); return true;
        }
    }
    /// <summary>Hasło było dobre: konto zaczyna od zera, a adres odzyskuje tę jedną próbę.</summary>
    public void Succeeded(string user, string ip) { lock (_gate) { _f.Remove(Norm(user)); if (_f.TryGetValue("i:" + ip, out var q) && q.Count > 0) q.Dequeue(); } }
}

/// <summary>
/// Sesje zakończone przyciskiem „Wyloguj”. Samo skasowanie ciasteczka w przeglądarce nie unieważnia jego kopii.
/// Lista leży obok kluczy ciasteczek, więc przetrwa restart; wpis znika, gdy sesja i tak by wygasła.
/// </summary>
public sealed class EndedSessions
{
    private readonly string _file; private readonly TimeSpan _life; private readonly Lock _gate = new(); private readonly Dictionary<string, DateTime> _ended = [];
    public EndedSessions(string dir, TimeSpan life)
    {
        _file = Path.Combine(dir, "ended-sessions.txt"); _life = life;
        if (File.Exists(_file)) foreach (var l in File.ReadLines(_file)) if (l.Split(' ') is [var id, var t] && long.TryParse(t, out var ticks)) _ended[id] = new(ticks, DateTimeKind.Utc);
    }
    public bool Contains(string id) { lock (_gate) return _ended.ContainsKey(id); }
    public void Add(string id)
    {
        lock (_gate)
        {
            var now = DateTime.UtcNow; foreach (var k in _ended.Where(x => x.Value < now).Select(x => x.Key).ToList()) _ended.Remove(k);
            _ended[id] = now + _life;
            File.WriteAllLines(_file + ".tmp", _ended.Select(x => $"{x.Key} {x.Value.Ticks}")); File.Move(_file + ".tmp", _file, true);
        }
    }
}

[SupportedOSPlatform("windows")]
internal static partial class PasswordLogon
{
    [LibraryImport("advapi32.dll", EntryPoint = "LogonUserW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool LogonUser(string user, string? domain, string password, int type, int provider, out SafeAccessTokenHandle token);

    /// <summary>Sprawdza hasło w domenie logowania i zwraca SID. Konta z innych domen i konta lokalne są odrzucane.</summary>
    public static string? Validate(string input, string password, AccessOptions o)
    {
        var name = input;
        if (input.Split('\\') is [var dom, var rest]) { if (!dom.Equals(o.NetBios, StringComparison.OrdinalIgnoreCase) && !dom.Equals(o.Domain, StringComparison.OrdinalIgnoreCase)) return null; name = rest; }
        if (name.Contains('\\')) return null;
        var upn = name.Contains('@') ? name : $"{name}@{o.Domain}";
        if (!upn.EndsWith("@" + o.Domain, StringComparison.OrdinalIgnoreCase)) return null;
        if (!LogonUser(upn, null, password, 3 /* network */, 0, out var t)) { _ = new Win32Exception(Marshal.GetLastWin32Error()); return null; }
        using (t) using (var id = new WindowsIdentity(t.DangerousGetHandle())) return id.User?.Value;
    }
}
