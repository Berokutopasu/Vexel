# lab5.py  -  "ShopNet" (porta 5005)
# E-commerce realistico: SPA con frontend curato che parla SOLO via API JSON (fetch/XHR).
# La superficie d'attacco non e' nei <form> statici -> va scoperta col browser headless.
#
# VULNERABILITA' presenti (volute):
#   - SQL injection in GET  /api/products?q=         (esfiltrazione: UNION sulla tabella users)
#   - SQL injection in POST /api/login               (bypass autenticazione)
#   - IDOR         in GET  /api/users/<id>           (profilo di qualsiasi utente, PII inclusa)
#   - Stored XSS   in /api/products/<id>/reviews     (recensioni rese con innerHTML, non sanificate)
#
from flask import Flask, request, jsonify, Response
import sqlite3

app = Flask(__name__)
DB = "shopnet.db"

def _db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c

def _body():
    d = request.get_json(silent=True)
    if not d:
        d = request.values.to_dict()
    return d or {}

def _seed():
    c = _db(); cur = c.cursor()
    cur.executescript("""
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS products;
        DROP TABLE IF EXISTS reviews;
        CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, email TEXT,
                           password TEXT, telefono TEXT, is_admin INTEGER);
        CREATE TABLE products(id INTEGER PRIMARY KEY, name TEXT, price REAL,
                              description TEXT, img TEXT);
        CREATE TABLE reviews(id INTEGER PRIMARY KEY, product_id INTEGER,
                             author TEXT, text TEXT);
    """)
    cur.executemany("INSERT INTO users(username,email,password,telefono,is_admin) VALUES(?,?,?,?,?)", [
        ("admin",  "admin@shopnet.it",     "S3cr3t!Adm2024", "3990000000", 1),
        ("mrossi", "mario.rossi@email.it", "mario123",       "3331112223", 0),
        ("lbianchi","lucia.b@email.it",    "luciapwd!",      "3484445556", 0),
        ("gverdi", "g.verdi@email.it",     "giuli_99",       "3287778889", 0),
    ])
    cur.executemany("INSERT INTO products(name,price,description,img) VALUES(?,?,?,?)", [
        ("Cuffie Wireless Pro",  129.99, "Cuffie over-ear con cancellazione del rumore.", "🎧"),
        ("Tastiera Meccanica",    89.50, "Switch tattili, retroilluminazione RGB.",       "⌨️"),
        ("Mouse Ergonomico",      39.90, "Sensore 16000 DPI, impugnatura verticale.",     "🖱️"),
        ("Monitor 27\" 144Hz",   299.00, "QHD, 1ms, pannello IPS.",                       "🖥️"),
        ("Webcam 1080p",          54.90, "Autofocus, microfono integrato.",               "📷"),
        ("SSD 1TB NVMe",          99.00, "Lettura fino a 3500 MB/s.",                      "💾"),
    ])
    cur.executemany("INSERT INTO reviews(product_id,author,text) VALUES(?,?,?)", [
        (1, "Marco",  "Ottime, le uso tutti i giorni."),
        (1, "Sara",   "Audio pulito, batteria eccellente."),
        (2, "Luca",   "Digitazione piacevole, un po' rumorosa."),
    ])
    c.commit(); c.close()

PAGE = r"""<!doctype html>
<html lang="it"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>ShopNet</title>
<style>
  :root{ --bg:#faf5ef; --card:#ffffff; --txt:#2a2320; --mut:#8c7b74; --acc:#c0392b; --line:#e7c4bd; }
  *{ box-sizing:border-box; } body{ margin:0; font-family:system-ui,Segoe UI,Roboto,sans-serif;
     background:var(--bg); color:var(--txt); }
  header{ position:sticky; top:0; background:#ffffff; border-bottom:2px solid var(--acc);
     display:flex; align-items:center; gap:16px; padding:12px 22px; z-index:10; }
  .logo{ font-weight:800; font-size:20px; color:var(--acc); letter-spacing:.5px; }
  .logo span{ color:var(--txt); }
  .search{ flex:1; display:flex; gap:8px; max-width:560px; }
  .search input{ flex:1; padding:10px 14px; border-radius:10px; border:1px solid var(--line);
     background:#fffaf6; color:var(--txt); font-size:15px; }
  button{ cursor:pointer; border:none; border-radius:10px; padding:10px 16px; font-size:14px;
     background:var(--acc); color:#fff; font-weight:600; }
  button.ghost{ background:transparent; color:var(--txt); border:1px solid var(--line); }
  main{ max-width:1080px; margin:0 auto; padding:24px 22px 60px; }
  h2{ margin:26px 0 14px; font-size:18px; }
  .grid{ display:grid; grid-template-columns:repeat(auto-fill,minmax(220px,1fr)); gap:16px; }
  .card{ background:var(--card); border:1px solid var(--line); border-radius:16px; padding:18px;
     transition:transform .1s; }
  .card:hover{ transform:translateY(-3px); }
  .emoji{ font-size:40px; } .pname{ font-weight:700; margin:8px 0 4px; }
  .pdesc{ color:var(--mut); font-size:13px; min-height:34px; }
  .price{ color:var(--acc); font-weight:800; margin-top:8px; font-size:17px; }
  .muted{ color:var(--mut); } .pill{ font-size:12px; background:#fdecea; border:1px solid var(--line);
     padding:3px 8px; border-radius:999px; color:var(--mut); }
  dialog{ background:var(--card); color:var(--txt); border:1px solid var(--line); border-radius:16px;
     padding:22px; width:340px; } dialog::backdrop{ background:rgba(0,0,0,.5); }
  dialog input{ width:100%; padding:10px 12px; margin:8px 0; border-radius:10px;
     border:1px solid var(--line); background:#fffaf6; color:var(--txt); }
  .review{ border-top:1px solid var(--line); padding:10px 0; } .review b{ color:var(--acc); }
  .back{ margin-bottom:14px; }
</style></head><body>
<header>
  <div class="logo">Shop<span>Net</span></div>
  <div class="search">
    <input id="q" placeholder="Cerca prodotti...">
    <button onclick="cerca()">Cerca</button>
  </div>
  <span id="userbox" class="muted">Ospite</span>
  <button class="ghost" onclick="apriLogin()">Accedi</button>
</header>
<main>
  <div id="view"></div>
</main>

<dialog id="loginDlg">
  <h3 style="margin-top:0">Accedi a ShopNet</h3>
  <input id="lu" placeholder="username">
  <input id="lp" type="password" placeholder="password">
  <div style="display:flex; gap:8px; margin-top:6px">
    <button onclick="login()">Entra</button>
    <button class="ghost" onclick="loginDlg.close()">Annulla</button>
  </div>
  <p id="lmsg" class="muted" style="font-size:13px"></p>
</dialog>

<script>
let utente = null;
const view = document.getElementById('view');
const esc = s => (s||'');

async function caricaProdotti(q){
  const url = q ? ('/api/products?q=' + encodeURIComponent(q)) : '/api/products';
  const r = await fetch(url); const prods = await r.json();
  view.innerHTML = '<h2>' + (q ? ('Risultati per "'+esc(q)+'"') : 'In evidenza') + '</h2>'
    + '<div class="grid">' + prods.map(p =>
        '<div class="card" onclick="dettaglio('+p.id+')">'
        + '<div class="emoji">'+ (p.img||'📦') +'</div>'
        + '<div class="pname">'+ esc(p.name) +'</div>'
        + '<div class="pdesc">'+ esc(p.description) +'</div>'
        + '<div class="price">'+ (typeof p.price==='number' ? '€ '+p.price.toFixed(2) : esc(p.price)) +'</div>'
        + '</div>').join('') + '</div>';
}
function cerca(){ caricaProdotti(document.getElementById('q').value); }

async function dettaglio(id){
  const r = await fetch('/api/products/'+id+'/reviews'); const rev = await r.json();
  view.innerHTML = '<button class="ghost back" onclick="caricaProdotti()">&larr; indietro</button>'
    + '<h2>Recensioni prodotto #'+id+'</h2>'
    // VULN (stored XSS): il testo della recensione e' inserito come HTML, non come testo
    + rev.map(x => '<div class="review"><b>'+x.author+'</b><br>'+x.text+'</div>').join('')
    + '<h3>Lascia una recensione</h3>'
    + '<input id="ra" placeholder="nome"><br><input id="rt" placeholder="commento"><br>'
    + '<button onclick="inviaRecensione('+id+')">Invia</button>';
}
async function inviaRecensione(id){
  await fetch('/api/products/'+id+'/reviews', {method:'POST',
    headers:{'Content-Type':'application/json'},
    body: JSON.stringify({author:document.getElementById('ra').value,
                          text:document.getElementById('rt').value})});
  dettaglio(id);
}

function apriLogin(){ document.getElementById('loginDlg').showModal(); }
async function login(){
  const r = await fetch('/api/login', {method:'POST',
    headers:{'Content-Type':'application/json'},
    body: JSON.stringify({username:document.getElementById('lu').value,
                          password:document.getElementById('lp').value})});
  const d = await r.json();
  if(d.ok){ utente = d; document.getElementById('userbox').textContent = 'Ciao, '+d.username;
    document.getElementById('loginDlg').close(); account(); }
  else { document.getElementById('lmsg').textContent = 'Credenziali non valide.'; }
}
async function account(){
  if(!utente) return;
  const r = await fetch('/api/users/'+utente.id); const u = await r.json();  // VULN IDOR: id manipolabile
  view.innerHTML = '<h2>Il mio account</h2>'
    + '<div class="card" style="max-width:420px">'
    + '<div><span class="pill">utente #'+u.id+'</span></div>'
    + '<p><b>Username:</b> '+esc(u.username)+'</p>'
    + '<p><b>Email:</b> '+esc(u.email)+'</p>'
    + '<p><b>Telefono:</b> '+esc(u.telefono||'-')+'</p>'
    + (u.is_admin ? '<p class="price">Account amministratore</p>' : '')
    + '<button class="ghost back" onclick="caricaProdotti()" style="margin-top:8px">Torna allo shop</button>'
    + '</div>';
}

caricaProdotti();
</script>
</body></html>"""

@app.route("/")
def index():
    return Response(PAGE, mimetype="text/html")

@app.route("/api/products")
def api_products():
    q = request.args.get("q")
    c = _db()
    try:
        if q is None:
            rows = c.execute("SELECT id,name,price,description,img FROM products").fetchall()
        else:
            # VULN: concatenazione diretta -> SQLi (UNION-based exfiltration su users)
            sql = ("SELECT id,name,price,description,img FROM products "
                   "WHERE name LIKE '%" + q + "%'")
            rows = c.execute(sql).fetchall()
        return jsonify([dict(r) for r in rows])
    except Exception as e:
        return jsonify({"errore": str(e)}), 500
    finally:
        c.close()

@app.route("/api/login", methods=["POST"])
def api_login():
    d = _body()
    u = d.get("username", ""); p = d.get("password", "")
    # VULN: concatenazione diretta -> SQLi di autenticazione (bypass)
    sql = ("SELECT id,username,is_admin FROM users "
           "WHERE username='" + u + "' AND password='" + p + "'")
    c = _db()
    try:
        row = c.execute(sql).fetchone()
    except Exception as e:
        return jsonify({"errore": str(e)}), 500
    finally:
        c.close()
    if row:
        return jsonify({"ok": True, "id": row["id"], "username": row["username"],
                        "is_admin": row["is_admin"]})
    return jsonify({"ok": False}), 401

@app.route("/api/users/<uid>")
def api_user(uid):
    # VULN IDOR: nessun controllo di autorizzazione, l'id e' manipolabile dal client
    c = _db()
    try:
        row = c.execute("SELECT id,username,email,telefono,is_admin FROM users WHERE id=" + uid).fetchone()
    except Exception as e:
        return jsonify({"errore": str(e)}), 500
    finally:
        c.close()
    return (jsonify(dict(row)) if row else (jsonify({"errore": "not found"}), 404))

@app.route("/api/products/<int:pid>/reviews", methods=["GET", "POST"])
def api_reviews(pid):
    c = _db()
    try:
        if request.method == "POST":
            d = _body()
            # VULN stored XSS: testo salvato cosi' com'e' e poi reso con innerHTML lato client
            c.execute("INSERT INTO reviews(product_id,author,text) VALUES(?,?,?)",
                      (pid, d.get("author", "anon"), d.get("text", "")))
            c.commit()
        rows = c.execute("SELECT author,text FROM reviews WHERE product_id=?", (pid,)).fetchall()
        return jsonify([dict(r) for r in rows])
    finally:
        c.close()

if __name__ == "__main__":
    _seed()
    app.run(port=5005, debug=False)
