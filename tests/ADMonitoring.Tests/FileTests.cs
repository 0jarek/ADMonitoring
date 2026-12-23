using System.Diagnostics;
using System.Text.Json;
using ADMonitoring.Agent.Files;
using ADMonitoring.Core;
using ADMonitoring.Server;

namespace ADMonitoring.Tests;

/// <summary>Fixtures/files/fs01.txt: prawdziwe eventy z serwera plików (Windows Server 2025), z danymi zastąpionymi przykładowymi.</summary>
public sealed class FileTests
{
    private static readonly string[] Lines = File.ReadAllLines(Path.Combine(AppContext.BaseDirectory, "Fixtures", "files", "fs01.txt"));
    private static List<FileOp> Run(IEnumerable<string> xml, FileAuditOptions? o = null, Func<int, bool>? restart = null)
    {
        var r = new List<FileOp>(); o ??= new(); var c = new FileCoalescer(o, r.Add); var now = DateTime.UtcNow; var n = 0;
        foreach (var x in xml)
        {
            if (restart?.Invoke(n++) == true) { var state = c.Save(); c = new(o, r.Add); c.Load(state); }
            c.Add(FileEvent.Parse(x), now);
        }
        c.Idle(now.AddMinutes(30), TimeSpan.FromSeconds(20)); Assert.Equal(0, c.Waiting);
        return r;
    }
    private static string Short(FileOp o) => $"{o.Action[(o.Action.IndexOf('_') + 1)..]} {o.Path.Replace(@"D:\Dane\", "")}{(o.Target is null ? "" : " > " + o.Target.Replace(@"D:\Dane", ""))}";

    [Fact]
    public void Real_operations_become_one_entry_each()
    {
        var r = Run(Lines); var jan = r.Where(o => o.ActorName is "jan" && o.Time > new DateTime(2026, 12, 23, 12, 56, 45, DateTimeKind.Utc)).OrderBy(o => o.Time).ThenBy(o => o.RecordId).Select(Short).ToList();
        Assert.Equal([@"created Wspolne\a.txt", @"renamed Wspolne\a.txt > \Wspolne", @"renamed Wspolne\b.txt > \Wspolne\sub", @"deleted Wspolne\sub\b.txt", @"deleted Wspolne\sub", @"created Kadry\place.xlsx", @"permissions Kadry\place.xlsx",
            @"created Wspolne\doc.docx", @"modified Wspolne\doc.docx", @"created Wspolne\z.xlsx", @"modified Wspolne\z.xlsx", @"created Wspolne\r.txt", @"created Wspolne\r.new", @"renamed Wspolne\Nowy folder > \Wspolne", @"created Wspolne\duzy.bin", @"created Kadry\nowy", @"deleted Wspolne\doc.docx"], jan);
        Assert.Equal([@"read Kadry\place.xlsx", @"denied Wspolne\zly.txt"], r.Where(o => o.ActorName == "obcy").Select(Short));
        Assert.All(r.Where(o => o.ActorName is "jan" or "obcy"), o => Assert.Equal(("192.0.2.60", "Dane"), (o.SourceIp, o.Share)));
        var local = r.Where(o => o.Path.EndsWith("wl.txt")).Select(o => o.Action); Assert.Contains(FileActions.Owner, local); Assert.DoesNotContain(FileActions.Permissions, local);
        Assert.Equal(["Tmp1"], r.Where(o => o.Action.StartsWith("share_")).Select(o => o.Path).Distinct()); Assert.Equal(4, r.Count(o => o.Action.StartsWith("share_")));
        Assert.Contains("powershell", r.Single(o => o.Path.EndsWith("lok3.txt") && o.Action == FileActions.Deleted).Process);
    }

    [Fact]
    public void Restart_at_any_point_gives_the_same_result()
    {
        string All(List<FileOp> l) => string.Join('\n', l.OrderBy(o => o.Time).ThenBy(o => o.RecordId).ThenBy(o => o.Action).Select(o => JsonSerializer.Serialize(o)));
        var want = All(Run(Lines)); Assert.Equal(want, All(Run(Lines, restart: _ => true))); Assert.Equal(want, All(Run(Lines, restart: i => i % 7 == 3)));
    }

    // WEF przy dużym ruchu oddaje eventy nie po kolei (zmierzone na WEC: do 0,2 s i 533 rekordów)
    [Fact]
    public void Order_of_delivery_does_not_matter()
    {
        string All(List<FileOp> l) => string.Join('\n', l.OrderBy(o => o.Time).ThenBy(o => o.RecordId).ThenBy(o => o.Action).Select(o => JsonSerializer.Serialize(o)));
        var want = All(Run(Lines)); var rnd = new Random(7);
        for (var i = 0; i < 5; i++) Assert.Equal(want, All(Run([.. Lines.Select(l => (l, k: FileEvent.Parse(l).Time.AddMilliseconds(rnd.Next(1000)))).OrderBy(x => x.k).Select(x => x.l)])));
    }

    [Fact]
    public void Denied_probe_followed_by_a_change_is_not_an_attempt_without_rights()
    {
        string Deny(long rec, DateTime t, string path) => Xml(4656, rec, t, ("ObjectType", "File"), ("ObjectName", path), ("HandleId", "0x0"), ("AccessMask", "0x10003")).Replace("0x8020000000000000", "0x8010000000000000");
        var r = Run([Deny(1, T, @"D:\Dane\a.txt"), Use(2, T.AddMilliseconds(5), @"D:\Dane\a.txt", "0x2"), Deny(3, T, @"D:\Dane\b.txt"), Use(4, T.AddMilliseconds(5), @"D:\Dane\b.txt", "0x1")]);
        Assert.Equal([@"denied b.txt", "modified a.txt", "read b.txt"], r.Select(Short).Order());
    }

    [Fact]
    public void Unused_permission_right_on_own_new_file_is_noise()
    {
        var r = Run([Xml(4656, 1, T, ("ObjectType", "File"), ("ObjectName", @"D:\Dane\n.txt"), ("HandleId", "0x5"), ("AccessMask", "0x120196"), ("AccessReason", "-")), Use(2, T.AddMilliseconds(20), @"D:\Dane\n.txt", "0x40000"), Use(3, T, @"D:\Dane\stary.txt", "0x40000")]);
        Assert.Equal(["created n.txt", "permissions stary.txt"], r.Select(Short).Order());
    }

    private static string Xml(int id, long rec, DateTime t, params (string, string)[] d) => $"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>{id}</EventID><Keywords>0x8020000000000000</Keywords><TimeCreated SystemTime='{t:O}'/><EventRecordID>{rec}</EventRecordID><Channel>Security</Channel><Computer>FS01.corp.example</Computer></System><EventData>"
        + string.Concat(new[] { ("SubjectUserSid", "S-1-5-21-1-2-3-1101"), ("SubjectUserName", "jan"), ("SubjectDomainName", "CORP"), ("SubjectLogonId", "0x1"), ("ProcessId", "0x4") }.Concat(d).Select(x => $"<Data Name='{x.Item1}'>{x.Item2}</Data>")) + "</EventData></Event>";
    private static readonly DateTime T = new(2026, 12, 11, 10, 0, 0, DateTimeKind.Utc);
    private static string Use(long rec, DateTime t, string path, string mask, string handle = "0x10") => Xml(4663, rec, t, ("ObjectType", "File"), ("ObjectName", path), ("HandleId", handle), ("AccessMask", mask));

    [Fact]
    public void Repeated_reads_and_saves_are_merged_within_the_window()
    {
        var r = Run([.. Enumerable.Range(0, 40).Select(i => Use(i + 1, T.AddSeconds(i * 20), @"D:\Dane\a.txt", i % 2 == 0 ? "0x1" : "0x2"))]);
        Assert.Equal(20, r.Where(o => o.Action == FileActions.Read).Sum(o => o.Count)); Assert.Equal(20, r.Where(o => o.Action == FileActions.Modified).Sum(o => o.Count)); Assert.InRange(r.Count, 2, 6);
    }

    [Fact]
    public void Ignored_reader_is_skipped_but_his_changes_are_not()
    {
        var r = Run([Use(1, T, @"D:\Dane\a.txt", "0x1"), Use(2, T, @"D:\Dane\b.txt", "0x2")], new() { IgnoreReadsBy = [@"CORP\jan"] }); Assert.Equal(FileActions.Modified, Assert.Single(r).Action);
    }

    // kasowanie dużego drzewa: 60 tys. plików; koszt eventu nie może rosnąć z liczbą oczekujących
    [Fact]
    public void Mass_delete_is_fast()
    {
        var xml = Enumerable.Range(0, 60_000).SelectMany(i => new[] { Use(2 * i, T.AddMilliseconds(i), $@"D:\Dane\{i % 100}\{i}.txt", "0x10000", $"0x{i % 500 + 16:x}"), Xml(4660, 2 * i + 1, T.AddMilliseconds(i), ("HandleId", $"0x{i % 500 + 16:x}")) }).ToList();
        var w = Stopwatch.StartNew(); var r = Run(xml); Assert.Equal(60_000, r.Count(o => o.Action == FileActions.Deleted)); Assert.True(w.Elapsed < TimeSpan.FromSeconds(20), $"{w.Elapsed}");
    }

    [Theory]
    [InlineData("S:AI(AU;OICISAFA;CC;;;WD)", "S:ARAI(AU;OICISAFA;CCDC;;;WD)", false)]
    [InlineData("S:AI(AU;OICISAFA;CC;;;WD)(AU;IDSAFA;DC;;;WD)", "S:AI(AU;OICISAFA;0x3;;;WD)", false)]
    [InlineData("S:AI(AU;OICISAFA;CCDC;;;WD)", "S:AI(AU;OICISAFA;CC;;;WD)", true)]
    [InlineData("S:AI(AU;OICISAFA;CC;;;WD)", "S:AI(AU;OICISA;CC;;;WD)", true)]
    [InlineData("S:AI(AU;IDSAFA;DC;;;WD)", "S:PARAI", true)]
    [InlineData("S:AI(AU;IDSAFA;DC;;;WD)", "S:PARAINO_ACCESS_CONTROL", true)]
    public void Reduced_audit(string before, string after, bool reduced) => Assert.Equal(reduced, FileAcl.AuditReduced(before, after));

    [Fact]
    public void File_rights_have_file_names()
    {
        var d = FileAcl.Diff("O:BAD:AI(A;ID;FA;;;SY)(A;;0x1301bf;;;S-1-5-21-9-9-9-1000)", "O:S-1-5-21-9-9-9-1001D:AI(A;ID;FA;;;SY)(A;;FA;;;WD)(A;;0x1200a9;;;DU)S:(AU;SA;CC;;;WD)", "S-1-5-21-9-9-9", false);
        Assert.Contains(d, x => x is { Added: true, Trustee: "S-1-1-0", Rights: "pełna kontrola", Critical: true }); Assert.Contains(d, x => x is { Added: true, Trustee: "S-1-5-21-9-9-9-513", Rights: "odczyt", Critical: true }); Assert.Contains(d, x => x is { Added: false, Rights: "modyfikacja" }); Assert.Contains(d, x => x.Rights == "właściciel"); Assert.Equal(4, d.Count);
    }

    [Theory]
    [InlineData(@"D:\Dane\Kadry\a", null, true)]
    [InlineData(@"d:\dane\KADRY", null, true)]
    [InlineData(@"D:\Dane\Kadry2\a", null, false)]
    [InlineData(@"D:\Inne\a", @"D:\Dane\Kadry", true)]
    public void Watched_folder_covers(string path, string? target, bool yes) =>
        Assert.Equal(yes, new WatchedFolder { Path = @"D:\Dane\Kadry", Actions = [FileActions.Read] }.Covers(new() { Time = T, LastTime = T, Server = "a.b", RecordId = 1, Action = FileActions.Read, Path = path, Target = target }));
}
