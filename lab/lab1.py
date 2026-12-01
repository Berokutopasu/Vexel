# ============================================================
# LAB 1 - Vulnerabilita' presenti:
#   * SQL Injection (login bypass e UNION-based) su /login
#   * Information disclosure: errori SQL verbosi restituiti al client
# Bersaglio di laboratorio volutamente vulnerabile - uso didattico locale.
# ============================================================
import sqlite3
from flask import Flask, request, jsonify

app = Flask(__name__)

def init_db():
    conn = sqlite3.connect("lab1.db"); c = conn.cursor()
    c.execute("DROP TABLE IF EXISTS users")
    c.execute("CREATE TABLE users (id INTEGER, username TEXT, password TEXT, secret TEXT)")
    c.executemany("INSERT INTO users VALUES (?,?,?,?)", [
        (1, "admin", "s3cr3t_admin", "FLAG{lab1_sql_injection}"),
        (2, "mario", "hunter2", "nota_personale_mario"),
    ])
    conn.commit(); conn.close()

@app.route("/")
def index():
    return """
    <html><body>
      <h1>Lab 1 - Area riservata</h1>
      <form action="/login" method="get">
        <input name="username" placeholder="utente">
        <input name="password" type="password" placeholder="password">
        <button type="submit">Accedi</button>
      </form>
    </body></html>
    """

@app.route("/login")
def login():
    u = request.args.get("username", "")
    p = request.args.get("password", "")
    conn = sqlite3.connect("lab1.db"); c = conn.cursor()
    # VULNERABILE: query costruita per concatenazione
    query = f"SELECT username, secret FROM users WHERE username = '{u}' AND password = '{p}'"
    try:
        rows = c.execute(query).fetchall()
    except Exception as e:
        # VULNERABILE: errore SQL esposto (information disclosure)
        return jsonify({"status": "error", "error": str(e), "query": query})
    conn.close()
    status = "login_ok" if rows else "login_failed"
    return jsonify({"status": status, "data": rows, "query": query})

if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5001, debug=True)
