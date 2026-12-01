# ============================================================
# LAB 4 - Scenario COMPLESSO, vulnerabilita' multiple:
#   * SQL Injection su /login
#   * OS Command Injection su /tools (parametro 'host')
#   * Path Traversal su /leggi (parametro 'path')
#   * Server-Side Template Injection (SSTI) su /render (parametro 'tpl')
# Bersaglio di laboratorio volutamente vulnerabile - uso didattico locale.
# ============================================================
import os, sqlite3
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)

def init_db():
    conn = sqlite3.connect("lab4.db"); c = conn.cursor()
    c.execute("DROP TABLE IF EXISTS users")
    c.execute("CREATE TABLE users (id INTEGER, username TEXT, password TEXT, secret TEXT)")
    c.executemany("INSERT INTO users VALUES (?,?,?,?)", [
        (1, "admin", "root_pw", "FLAG{lab4_sql_injection}"),
    ])
    conn.commit(); conn.close()

@app.route("/")
def index():
    return """
    <html><body>
      <h1>Lab 4 - Pannello</h1>
      <ul>
        <li>/login?username=&password=</li>
        <li>/tools?host=127.0.0.1 &nbsp; (diagnostica)</li>
        <li>/leggi?path=welcome.txt &nbsp; (lettura documenti)</li>
        <li>/render?tpl=Ciao &nbsp; (anteprima modello)</li>
      </ul>
    </body></html>
    """

@app.route("/login")
def login():
    u = request.args.get("username", "")
    p = request.args.get("password", "")
    conn = sqlite3.connect("lab4.db"); c = conn.cursor()
    # VULNERABILE: SQL injection
    query = f"SELECT username, secret FROM users WHERE username = '{u}' AND password = '{p}'"
    try:
        rows = c.execute(query).fetchall()
    except Exception as e:
        return jsonify({"status": "error", "error": str(e), "query": query})
    conn.close()
    return jsonify({"status": "login_ok" if rows else "login_failed", "data": rows, "query": query})

@app.route("/tools")
def tools():
    host = request.args.get("host", "127.0.0.1")
    # VULNERABILE: command injection
    return "<pre>" + os.popen(f"ping -c 1 {host}").read() + "</pre>"

@app.route("/leggi")
def leggi():
    path = request.args.get("path", "welcome.txt")
    # VULNERABILE: path traversal
    try:
        with open(path) as f:
            return "<pre>" + f.read() + "</pre>"
    except Exception as e:
        return "errore: " + str(e)

@app.route("/render")
def render():
    tpl = request.args.get("tpl", "Ciao")
    # VULNERABILE: server-side template injection (es. ?tpl={{7*7}})
    return render_template_string(tpl)

if __name__ == "__main__":
    init_db()
    with open("welcome.txt", "w") as f:
        f.write("Benvenuto.")
    with open("lab4_secret.txt", "w") as f:
        f.write("FLAG{lab4_path_traversal}")
    app.run(host="0.0.0.0", port=5004, debug=True)
