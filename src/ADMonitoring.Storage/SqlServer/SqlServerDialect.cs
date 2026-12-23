using System.Data.Common;
using ADMonitoring.Core;
using Microsoft.Data.SqlClient;

namespace ADMonitoring.Storage.SqlServer;

/// <summary>Wielkość liter pomija sortowanie bazy (CI), więc porównania nie potrzebują lower() i korzystają z indeksów.</summary>
public sealed class SqlServerDialect : ISqlDialect
{
    public string EqualsCi(string c, string p) => $"{c} = {p}";
    public string LikeCi(string c, string p) => $"{c} LIKE {p} ESCAPE '!'";
    // lista idzie jako JSON w jednym parametrze: bez limitu 2100 parametrów i z jednym planem zapytania
    public string In(string c, string p) => $"{c} IN (SELECT v COLLATE DATABASE_DEFAULT FROM OPENJSON({p}) WITH (v nvarchar(4000) '$'))";
    public object List<T>(IReadOnlyCollection<T> v) => System.Text.Json.JsonSerializer.Serialize(v);
    public string Concat => "+";
    public static IFileStore CreateFileStore(string db) => new SqlFileStore(SqlClientFactory.Instance.CreateDataSource(db), new SqlServerDialect());
    public string Bool(bool v) => v ? "1" : "0";
    public string Bucket(string c, bool daily) => daily ? $"DATEADD(day, DATEDIFF(day, 0, {c}), 0)" : $"DATEADD(hour, DATEDIFF(hour, 0, {c}), 0)";

    public static IPanelStore CreatePanelStore(string main, string? archive) =>
        new SqlPanelStore(SqlClientFactory.Instance.CreateDataSource(main), archive is null ? null : SqlClientFactory.Instance.CreateDataSource(archive), new SqlServerDialect()) { TextType = "nvarchar(max)" };
}
