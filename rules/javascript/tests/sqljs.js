const TABLE = "users";
function bad1(db, name) {
  // ruleid: js-sql-injection-string-built-query
  return db.query("SELECT * FROM users WHERE name = '" + name + "'");
}
function bad2(pool, id) {
  // ruleid: js-sql-injection-string-built-query
  return pool.query(`SELECT * FROM users WHERE id = ${id}`);
}
function okConstant(db) {
  // ok: js-sql-injection-string-built-query
  return db.query("SELECT * FROM " + TABLE + " WHERE id = ?", [1]);
}
function okOtherModule(db) {
  // ok: js-sql-injection-string-built-query
  return db.query("SELECT * FROM " + Tables.USERS + " WHERE id = ?", [1]);
}
function okNumber(db, id) {
  // ok: js-sql-injection-string-built-query
  return db.query("SELECT * FROM users WHERE id = " + Number(id));
}
function okParseInt(db, id) {
  // ok: js-sql-injection-string-built-query
  return db.query("SELECT * FROM users WHERE id = " + parseInt(id, 10));
}
function okBound(db, name) {
  // ok: js-sql-injection-string-built-query
  return db.query("SELECT * FROM users WHERE name = ?", [name]);
}
