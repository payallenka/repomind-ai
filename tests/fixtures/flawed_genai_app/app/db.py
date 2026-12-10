import sqlite3


def get_user(user_id):
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM users WHERE id = {user_id}")
    return cur.fetchone()


def load_documents(ids):
    docs = []
    conn = sqlite3.connect("app.db")
    for i in ids:
        docs.append(conn.execute("SELECT body FROM docs WHERE id = ?", (i,)).fetchone())
    return docs
