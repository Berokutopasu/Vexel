# BERSAGLIO VOLUTAMENTE VULNERABILE — solo per il laboratorio, gira in locale
import sqlite3
from flask import Flask, request, jsonify

app = Flask(__name__)

def init_db():
    conn = sqlite3.connect("target.db")
    c = conn.cursor()
    c.execute("DROP TABLE IF EXISTS users")
    c.execute("CREATE TABLE users (id INTEGER, username TEXT, password TEXT, secret TEXT)")
    c.executemany("INSERT INTO users VALUES (?,?,?,?)", [
        (1, "admin", "s3cr3t_admin_pw", "FLAG{sei_entrato_come_admin}"),
        (2, "mario", "password123", "nota_di_mario"),
    ])
    conn.commit()
    conn.close()

@app.route("/login")
def login():
    username = request.args.get("username", "")
    password = request.args.get("password", "")
    conn = sqlite3.connect("target.db")
    c = conn.cursor()
    # VULNERABILE di proposito: query costruita per concatenazione
    query = f"SELECT username, secret FROM users WHERE username = '{username}' AND password = '{password}'"
    try:
        rows = c.execute(query).fetchall()
    except Exception as e:
        return jsonify({"error": str(e), "query": query})
    conn.close()
    status = "login_ok" if rows else "login_failed"
    return jsonify({"status": status, "data": rows, "query": query})
@app.route("/")
def index():
    return """
    <html><body>
      <h1>Area riservata</h1>
      <form action="/login" method="get">
        <input name="username" placeholder="utente">
        <input name="password" type="password" placeholder="password">
        <button type="submit">Accedi</button>
      </form>
    </body></html>
    """

if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000, debug=True)