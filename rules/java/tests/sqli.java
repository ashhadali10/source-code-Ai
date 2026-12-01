import java.sql.*;
import javax.servlet.http.HttpServletRequest;
import org.springframework.jdbc.core.JdbcTemplate;

public class SqliCases {
    static final String TABLE = "users";
    JdbcTemplate jdbcTemplate;

    // ---------------- should be reported ----------------
    void concatAtCall(Statement stmt, String name) throws Exception {
        // ruleid: java-sql-dynamic-query-no-preparedstatement
        stmt.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
    }
    void formatAtCall(Connection conn, String name) throws Exception {
        // ruleid: java-sql-dynamic-query-no-preparedstatement
        conn.prepareStatement(String.format("SELECT * FROM users WHERE name = '%s'", name));
    }
    void localVariable(Statement stmt, String id) throws Exception {
        String q = "SELECT * FROM users WHERE id = " + id;
        // ruleid: java-sql-dynamic-query-no-preparedstatement
        stmt.executeQuery(q);
    }
    void appendVariable(Connection conn, String col, String val) throws Exception {
        String q = "SELECT * FROM users WHERE 1=1";
        q += " AND " + col + " = '" + val + "'";
        // ruleid: java-sql-dynamic-query-no-preparedstatement
        conn.prepareStatement(q);
    }
    void jdbcTemplateConcat(String name) {
        // ruleid: java-sql-dynamic-query-no-preparedstatement
        jdbcTemplate.query("SELECT * FROM users WHERE name = '" + name + "'", (rs, i) -> rs.getString(1));
    }
    void tainted(HttpServletRequest request, Statement stmt) throws Exception {
        String id = request.getParameter("id");
        // ruleid: java-sql-injection-tainted, java-sql-dynamic-query-no-preparedstatement
        stmt.executeQuery("SELECT * FROM users WHERE id = " + id);
    }

    // ---------------- must NOT be reported ----------------
    void constantFromOtherClass(Statement stmt) throws Exception {
        // ok: java-sql-dynamic-query-no-preparedstatement
        stmt.executeQuery(Queries.GET_USER);
    }
    void queryFromMethodOfOtherClass(Statement stmt, int x) throws Exception {
        // ok: java-sql-dynamic-query-no-preparedstatement
        stmt.executeQuery(QueryBuilder.build(x));
    }
    void queryIsMethodParameter(Statement stmt, String sql) throws Exception {
        // ok: java-sql-dynamic-query-no-preparedstatement
        stmt.executeQuery(sql);
    }
    void tableConstantOnly(Connection conn) throws Exception {
        // ok: java-sql-dynamic-query-no-preparedstatement
        conn.prepareStatement("SELECT * FROM " + TABLE + " WHERE id = ?");
    }
    void otherClassConstant(Connection conn) throws Exception {
        // ok: java-sql-dynamic-query-no-preparedstatement
        conn.prepareStatement("SELECT * FROM " + Tables.USERS + " WHERE id = ?");
    }
    void literalsOnly(Connection conn) throws Exception {
        // ok: java-sql-dynamic-query-no-preparedstatement
        conn.prepareStatement("SELECT * FROM users " + "WHERE id = ?");
    }
    void appendLiteralFragments(Connection conn, boolean byName) throws Exception {
        String q = "SELECT * FROM users WHERE 1=1";
        if (byName) { q += " AND name = ?"; }
        // ok: java-sql-dynamic-query-no-preparedstatement
        conn.prepareStatement(q);
    }
    void placeholderList(Connection conn, int n) throws Exception {
        String placeholders = String.join(",", java.util.Collections.nCopies(n, "?"));
        // ok: java-sql-dynamic-query-no-preparedstatement
        conn.prepareStatement("SELECT * FROM users WHERE id IN (" + placeholders + ")");
    }
    void parameterized(Connection conn, String name) throws Exception {
        // ok: java-sql-dynamic-query-no-preparedstatement
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?");
        ps.setString(1, name);
    }
    void jdbcTemplateBound(String name) {
        // ok: java-sql-dynamic-query-no-preparedstatement
        jdbcTemplate.query("SELECT * FROM users WHERE name = ?", new Object[]{name}, (rs, i) -> rs.getString(1));
    }
    void configObjectNotRequest(Config cfg, Statement stmt) throws Exception {
        String id = cfg.getParameter("id");
        // ruleid: java-sql-dynamic-query-no-preparedstatement
        stmt.executeQuery("SELECT * FROM users WHERE id = " + id);
    }
    void numericIsSanitized(HttpServletRequest request, Statement stmt) throws Exception {
        int id = Integer.parseInt(request.getParameter("id"));
        // ok: java-sql-injection-tainted, java-sql-dynamic-query-no-preparedstatement
        stmt.executeQuery("SELECT * FROM users WHERE id = " + id);
    }
}
