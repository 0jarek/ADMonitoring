using System.Data;
using Dapper;

namespace ADMonitoring.Storage;

public static class SchemaVersion { public const int Main = 10, Archive = 4, Files = 2; }

internal static class DapperSetup
{
    private sealed class Utc : SqlMapper.TypeHandler<DateTime>
    {
        public override DateTime Parse(object value) => DateTime.SpecifyKind((DateTime)value, DateTimeKind.Utc);
        public override void SetValue(IDbDataParameter p, DateTime v)
        {
            if (p is Microsoft.Data.SqlClient.SqlParameter s) s.SqlDbType = SqlDbType.DateTime2;     // domyślny datetime zaokrągla do 3 ms
            p.Value = v.Kind == DateTimeKind.Local ? v.ToUniversalTime() : DateTime.SpecifyKind(v, DateTimeKind.Utc);
        }
    }
    private static readonly Lazy<bool> Once = new(() =>
    {
        DefaultTypeMap.MatchNamesWithUnderscores = true;
        SqlMapper.RemoveTypeMap(typeof(DateTime)); SqlMapper.RemoveTypeMap(typeof(DateTime?));
        SqlMapper.AddTypeHandler(new Utc());
        return true;
    });
    public static void Apply() => _ = Once.Value;
}
