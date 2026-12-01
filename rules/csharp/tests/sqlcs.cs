using System.Data.SqlClient;
public class SqlCases {
    const string TABLE = "users";
    void concatAtCall(SqlConnection conn, string name) {
        // ruleid: csharp-sql-injection-concatenation
        var cmd = new SqlCommand("SELECT * FROM users WHERE name = '" + name + "'", conn);
    }
    void interpolated(SqlConnection conn, string name) {
        // ruleid: csharp-sql-injection-concatenation
        var cmd = new SqlCommand($"SELECT * FROM users WHERE name = '{name}'", conn);
    }
    void builtInVariable(SqlConnection conn, string name) {
        var sql = "SELECT * FROM users WHERE name = '" + name + "'";
        // ruleid: csharp-sql-built-in-variable
        var cmd = new SqlCommand(sql, conn);
    }
    void constantTable(SqlConnection conn) {
        // ok: csharp-sql-injection-concatenation
        var cmd = new SqlCommand("SELECT * FROM " + TABLE + " WHERE id = @id", conn);
    }
    void otherClassConstant(SqlConnection conn) {
        // ok: csharp-sql-injection-concatenation
        var cmd = new SqlCommand(Queries.GetUser, conn);
    }
    void otherClassMethod(SqlConnection conn, int x) {
        // ok: csharp-sql-injection-concatenation, csharp-sql-built-in-variable
        var cmd = new SqlCommand(QueryBuilder.Build(x), conn);
    }
    void paramIsQuery(SqlConnection conn, string sql) {
        // ok: csharp-sql-injection-concatenation, csharp-sql-built-in-variable
        var cmd = new SqlCommand(sql, conn);
    }
    void numeric(SqlConnection conn, int id) {
        // ok: csharp-sql-injection-concatenation
        var cmd = new SqlCommand("SELECT * FROM users WHERE id = " + id, conn);
    }
    void parameterized(SqlConnection conn, string name) {
        // ok: csharp-sql-injection-concatenation
        var cmd = new SqlCommand("SELECT * FROM users WHERE name = @name", conn);
        cmd.Parameters.AddWithValue("@name", name);
    }
}
