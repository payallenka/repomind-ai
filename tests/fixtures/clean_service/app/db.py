import sqlite3

TABLE = "notes"
_conn = sqlite3.connect("notes.db", check_same_thread=False)


def notes_for_user(user):
    return _conn.execute("SELECT id, body FROM notes WHERE owner = ?", (user,)).fetchall()


def find_notes(user, term):
    # The pattern is built with an f-string but passed as a bound parameter.
    return _conn.execute("SELECT id, body FROM notes WHERE owner = ? AND body LIKE ?", (user, f"%{term}%")).fetchall()


def log_lookup(user):
    print(f"SELECT on {TABLE} for {user}")


def remove(user, note_id):
    try:
        _conn.execute("DELETE FROM notes WHERE id = ? AND owner = ?", (note_id, user))
    except sqlite3.OperationalError as exc:
        raise RuntimeError("delete failed") from exc
