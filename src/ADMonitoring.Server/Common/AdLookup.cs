using System.DirectoryServices.Protocols;
using System.Security.Principal;

namespace ADMonitoring.Server;

public sealed record AdUser(string Sid, string SamName, string DisplayName, bool Active, HashSet<string> Groups);

/// <summary>Aktualny stan konta i jego grup (także zagnieżdżonych) w domenie logowania. Połączenie Kerberos na koncie usługi.</summary>
public sealed class AdLookup(AccessOptions o) : IAdminCheck
{
    private LdapConnection Open()
    {
        var c = new LdapConnection(new LdapDirectoryIdentifier(o.Domain, 389)) { AuthType = AuthType.Kerberos, Timeout = TimeSpan.FromSeconds(15) };
        c.SessionOptions.ProtocolVersion = 3; c.SessionOptions.Signing = true; c.SessionOptions.Sealing = true;
        c.Bind();
        return c;
    }
    private static SearchResultEntry? One(LdapConnection c, string dn, string filter, SearchScope scope, params string[] attrs)
    {
        try { var r = (SearchResponse)c.SendRequest(new SearchRequest(dn, filter, scope, attrs)); return r.Entries.Count > 0 ? r.Entries[0] : null; }
        catch (DirectoryOperationException ex) when (ex.Response?.ResultCode == ResultCode.NoSuchObject) { return null; }
    }
    private static string? Str(SearchResultEntry e, string a) => e.Attributes[a]?.GetValues(typeof(string)).OfType<string>().FirstOrDefault();

    public AdUser? Find(string sid)
    {
        _ = new SecurityIdentifier(sid);    // tylko poprawny SID trafia do zapytania
        using var c = Open();
        if (One(c, $"<SID={sid}>", "(objectClass=user)", SearchScope.Base, "sAMAccountName", "displayName", "userAccountControl", "accountExpires", "tokenGroups") is not { } e) return null;
        var uac = int.Parse(Str(e, "userAccountControl") ?? "2"); var exp = long.Parse(Str(e, "accountExpires") ?? "0");
        var groups = e.Attributes["tokenGroups"]?.GetValues(typeof(byte[])).Cast<byte[]>().Select(b => new SecurityIdentifier(b, 0).Value).ToHashSet() ?? [];
        var sam = Str(e, "sAMAccountName")!;
        return new(sid, sam, Str(e, "displayName") ?? sam, (uac & 2) == 0 && (exp is 0 or long.MaxValue || DateTime.FromFileTimeUtc(exp) > DateTime.UtcNow), groups);
    }

    public string? GroupSid(string name)
    {
        using var c = Open();
        var root = Str(One(c, "", "(objectClass=*)", SearchScope.Base, "defaultNamingContext")!, "defaultNamingContext")!;
        var esc = name.Replace("\\", "\\5c").Replace("*", "\\2a").Replace("(", "\\28").Replace(")", "\\29");
        return One(c, root, $"(&(objectCategory=group)(sAMAccountName={esc}))", SearchScope.Subtree, "objectSid")?.Attributes["objectSid"]?.GetValues(typeof(byte[])).Cast<byte[]>().Select(b => new SecurityIdentifier(b, 0).Value).FirstOrDefault();
    }

    public Task<bool> IsAdminAsync(string sid, CancellationToken ct) => Task.Run(() => Find(sid) is { Active: true } u && GroupSid(o.AdminGroup) is { } g && u.Groups.Contains(g), ct);
}
