# SQL injection (CWE-89)

## Applies when
A query is built by joining, formatting or interpolating values into SQL text.

## Required result
- Every value is a bound parameter, in the placeholder style of the database library that the file uses: `?` for sqlite3, `%s` for psycopg and MySQL, `:name` for SQLAlchemy `text()`, `$1` for node-postgres.
- A table name, column or sort direction cannot be a parameter. Pick it from a fixed list.
- The query returns the same rows for normal input.

## Examples
Before (Python, sqlite3):
```python
db.execute(f"SELECT * FROM users WHERE name = '{name}'")
```
After:
```python
db.execute("SELECT * FROM users WHERE name = ?", (name,))
```
LIKE: `db.execute("SELECT * FROM items WHERE title LIKE ?", (f"%{term}%",))`

Sorting:
```python
COLUMNS = {"name": "name", "date": "created_at"}
db.execute("SELECT * FROM items ORDER BY " + COLUMNS.get(sort, "name"))
```
JavaScript: `pool.query("SELECT * FROM users WHERE name = $1", [name])`

## Do not
- Escape or remove quotes.
- Leave quotes around a placeholder, as in `'?'` or `'%s'`.
- Use `%` or an f-string together with `%s` placeholders. The value must be a separate argument.

## Answer no_safe_fix when
- The whole query comes from outside or from a model.
- The database library, and so the placeholder style, cannot be seen.
- Only fixed values reach the query. Explain that this may be a false alarm.

## Verify
Test a normal value, a name with an apostrophe such as `O'Brien`, and `' OR '1'='1`.
