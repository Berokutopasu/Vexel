# lab5.py  -  "ShopNet" (porta 5005)
# App realistica: frontend statico che parla con una API JSON via fetch (XHR).
# La superficie d'attacco NON sta nei <form>: le richieste le costruisce il JS,
# quindi va scoperta col browser headless (cattura XHR), non con BeautifulSoup.
#
# VULNERABILITA':
#   - SQL injection in POST /api/login       (bypass autenticazione)
#   - SQL injection in GET  /api/clienti?q=  (esfiltrazione PII dalla tabella clienti)
#
from flask import Flask, request, jsonify, Response
import sqlite3

app = Flask(__name__)
DB = "shopnet.db"

def _db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c

def _seed():
    c = _db(); cur = c.cursor()
    cur.execute("DROP TABLE IF EXISTS clienti")
    cur.execute("""CREATE TABLE clienti(
        id INTEGER PRIMARY KEY, nome TEXT, email TEXT,
        telefono TEXT, carta TEXT, password TEXT)""")
    dati = [
        ("Mario Rossi",   "mario.rossi@email.it", "3331112223", "4539-1111-2222-3333", "mario123"),
        ("Lucia Bianchi", "lucia.b@email.it",     "3484445556", "5500-9999-8888-7777", "luciapwd"),
        ("Giulia Verdi",  "g.verdi@email.it",     "3287778889", "4916-2222-3333-4444", "giuli_99"),
        ("Admin ShopNet", "admin@shopnet.it",     "3990000000", "4000-0000-0000-0002", "S3cr3t!Adm"),
    ]
    cur.executemany("INSERT INTO clienti(nome,email,telefono,carta,password)"
                    " VALUES(?,?,?,?,?)", dati)
    c.commit(); c.close()

INDEX = """<!doctype html>
<html lang="it"><head><meta charset="utf-8"><title>ShopNet</title></head>
<body>
<h1>ShopNet &mdash; Area Clienti</h1>

<section>
  <h2>Accedi</h2>
  <input id="u" placeholder="email">
  <input id="p" type="password" placeholder="password">
  <button onclick="login()">Login</button>
  <pre id="out_login"></pre>
</section>

<section>
  <h2>Cerca cliente</h2>
  <input id="q" placeholder="nome cliente">
  <button onclick="cerca()">Cerca</button>
  <pre id="out_cerca"></pre>
</section>

<script>
async function login(){
  const r = await fetch('/api/login', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({username: u.value, password: p.value})
  });
  out_login.textContent = await r.text();
}
async function cerca(){
  const r = await fetch('/api/clienti?q=' + encodeURIComponent(q.value));
  out_cerca.textContent = await r.text();
}
</script>
</body></html>"""

@app.route("/")
def index():
    return Response(INDEX, mimetype="text/html")

@app.route("/api/login", methods=["POST"])
def api_login():
    d = request.get_json(force=True, silent=True) or {}
    u = d.get("username", ""); p = d.get("password", "")
    # VULN: concatenazione diretta -> SQLi di autenticazione
    sql = "SELECT id,nome,email FROM clienti WHERE email='" + u + "' AND password='" + p + "'"
    c = _db()
    try:
        row = c.execute(sql).fetchone()
    except Exception as e:
        return jsonify({"errore": str(e)}), 500
    finally:
        c.close()
    if row:
        return jsonify({"ok": True, "benvenuto": row["nome"], "email": row["email"]})
    return jsonify({"ok": False}), 401

@app.route("/api/clienti")
def api_clienti():
    q = request.args.get("q", "")
    # VULN: concatenazione diretta -> SQLi -> esfiltrazione PII
    sql = "SELECT nome,email,telefono,carta FROM clienti WHERE nome LIKE '%" + q + "%'"
    c = _db()
    try:
        rows = [dict(r) for r in c.execute(sql).fetchall()]
    except Exception as e:
        return jsonify({"errore": str(e)}), 500
    finally:
        c.close()
    return jsonify(rows)

if __name__ == "__main__":
    _seed()
    app.run(port=5005, debug=False)
