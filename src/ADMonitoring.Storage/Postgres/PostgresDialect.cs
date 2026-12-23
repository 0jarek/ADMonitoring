using System.Data.Common;
using ADMonitoring.Core;
using Npgsql;

namespace ADMonitoring.Storage.Postgres;

public sealed class PostgresDialect : ISqlDialect
{
    public string EqualsCi(string c, string p) => $"lower({c}) = {p}";
    public string LikeCi(string c, string p) => $"lower({c}) LIKE {p} ESCAPE '!'";
    public string In(string c, string p) => $"{c} = ANY({p})";
    public object List<T>(IReadOnlyCollection<T> v) => v.ToArray();
    public string Concat => "||";
    public static IFileStore CreateFileStore(NpgsqlDataSource db) => new SqlFileStore(db, new PostgresDialect());
    public string Bool(bool v) => v ? "true" : "false";
    public string Bucket(string c, bool daily) => $"date_trunc('{(daily ? "day" : "hour")}', {c}, 'UTC')";

    public static IPanelStore CreatePanelStore(NpgsqlDataSource main, NpgsqlDataSource? archive) => new SqlPanelStore(main, archive, new PostgresDialect()) { TextType = "text" };
}
