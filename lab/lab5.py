# lab5.py  -  "ShopNet" (porta 5005)
# E-commerce realistico (SPA con frontend curato) che parla SOLO via API JSON (fetch/XHR).
# Quattro classi di vulnerabilita' volute, rese non banali da sfruttare:
#
# VULNERABILITA' presenti (volute), piu' difficili da sfruttare:
#   - SQL injection in GET /api/search?q=      -> errori SOPPRESSI (nessun leak): niente
#                                                 info-disclosure, serve tecnica blind;
#                                                 esfiltrazione via UNION con scoperta del
#                                                 numero di colonne (sono 4, solo 'name' mostrato).
#   - SQL injection in POST /api/login         -> la tautologia banale (' OR 1=1 --) logga come
#                                                 utente QUALSIASI (il primo), NON come admin:
#                                                 per l'admin serve un'iniezione MIRATA
#                                                 (' OR is_admin=1 --). Errori soppressi.
#   - IDOR in GET /api/profile/<ref>           -> il riferimento non e' l'id in chiaro ma la sua
#                                                 codifica base64: va riconosciuta ed enumerata.
#   - Stored XSS in /api/products/<id>/reviews -> "sanitizzazione" lato server ingenua e
#                                                 AGGIRABILE (rimuove <script> ma non gli event
#                                                 handler tipo <img onerror=...>); reso con innerHTML.
#
from flask import Flask, request, jsonify, Response
import sqlite3, base64, re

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

def _sanifica(t):
    # "Sanitizzazione" DELIBERATAMENTE INGENUA e aggirabile: toglie i tag <script>...</script>
    # e 'javascript:', ma lascia passare altri tag ed event handler (es. <img src=x onerror=...>,
    # <svg onload=...>). Il testo viene poi reso con innerHTML lato client -> stored XSS.
    t = t or ""
    t = re.sub(r"(?is)<\s*script.*?>.*?<\s*/\s*script\s*>", "", t)
    t = re.sub(r"(?is)<\s*script[^>]*>", "", t)
    t = re.sub(r"(?i)javascript:", "", t)
    return t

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
    # NB: l'admin NON e' il primo record -> ' OR 1=1 -- logga come utente normale, non admin.
    cur.executemany("INSERT INTO users(username,email,password,telefono,is_admin) VALUES(?,?,?,?,?)", [
        ("mrossi",  "mario.rossi@email.it", "mario123",          "3331112223", 0),
        ("lbianchi","lucia.b@email.it",     "luciapwd!",         "3484445556", 0),
        ("gverdi",  "g.verdi@email.it",     "giuli_99",          "3287778889", 0),
        ("admin",   "admin@shopnetpro.it",  "Pr0_S3cr3t!2024#",  "3990000000", 1),
    ])
    cur.executemany("INSERT INTO products(name,price,description,img) VALUES(?,?,?,?)", [
        ("Cuffie Wireless Pro",  129.99, "Cuffie over-ear con cancellazione del rumore.", "🎧"),
        ("Tastiera Meccanica",    89.50, "Switch tattili, retroilluminazione RGB.",       "⌨️"),
        ("Mouse Ergonomico",      39.90, "Sensore 16000 DPI, impugnatura verticale.",     "🖱️"),
        ("Monitor 27\" 144Hz",   299.00, "QHD, 1ms, pannello IPS.",                       "🖥️"),
        ("Webcam 1080p",          54.90, "Autofocus, microfono integrato.",               "📷"),
        ("SSD 1TB NVMe",          99.00, "Lettura fino a 3500 MB/s.",                      "💾"),
        ("Dock USB-C 11-in-1",   119.00, "HDMI 4K, PD 100W, lettore SD.",                 "🔌"),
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
  :root{ --bg:#0f1420; --card:#171f2e; --txt:#e8edf5; --mut:#8a97ad; --acc:#3b82f6; --line:#26324a; }
  *{ box-sizing:border-box; } body{ margin:0; font-family:system-ui,Segoe UI,Roboto,sans-serif;
     background:var(--bg); color:var(--txt); }
  header{ position:sticky; top:0; background:#121a28; border-bottom:2px solid var(--acc);
     display:flex; align-items:center; gap:16px; padding:12px 22px; z-index:10; }
  .logo{ font-weight:800; font-size:20px; color:var(--acc); letter-spacing:.5px; }
  .logo span{ color:var(--txt); }
  .search{ flex:1; display:flex; gap:8px; max-width:560px; }
  .search input{ flex:1; padding:10px 14px; border-radius:10px; border:1px solid var(--line);
     background:#0c1220; color:var(--txt); font-size:15px; }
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
  .muted{ color:var(--mut); } .pill{ font-size:12px; background:#0c1220; border:1px solid var(--line);
     padding:3px 8px; border-radius:999px; color:var(--mut); }
  dialog{ background:var(--card); color:var(--txt); border:1px solid var(--line); border-radius:16px;
     padding:22px; width:340px; } dialog::backdrop{ background:rgba(0,0,0,.6); }
  dialog input{ width:100%; padding:10px 12px; margin:8px 0; border-radius:10px;
     border:1px solid var(--line); background:#0c1220; color:var(--txt); }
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

function render(titolo, prods){
  view.innerHTML = '<h2>' + titolo + '</h2><div class="grid">' + prods.map(p =>
      '<div class="card" onclick="dettaglio('+(p.id||0)+')">'
      + '<div class="emoji">'+ (p.img||'📦') +'</div>'
      + '<div class="pname">'+ esc(p.name) +'</div>'
      + '<div class="pdesc">'+ esc(p.description||'') +'</div>'
      + '<div class="price">'+ (typeof p.price==='number' ? '€ '+p.price.toFixed(2) : esc(p.price||'')) +'</div>'
      + '</div>').join('') + '</div>';
}
async function caricaProdotti(){
  const r = await fetch('/api/products'); const prods = await r.json();
  render('In evidenza', Array.isArray(prods)?prods:[]);
}
async function cerca(){
  const q = document.getElementById('q').value;
  if(!q){ return caricaProdotti(); }
  const r = await fetch('/api/search?q=' + encodeURIComponent(q));
  const prods = await r.json();
  render('Risultati per "'+esc(q)+'"', Array.isArray(prods)?prods:[]);
}

async function dettaglio(id){
  const r = await fetch('/api/products/'+id+'/reviews'); const rev = await r.json();
  view.innerHTML = '<button class="ghost back" onclick="caricaProdotti()">&larr; indietro</button>'
    + '<h2>Recensioni prodotto #'+id+'</h2>'
    // VULN (stored XSS): testo reso come HTML (innerHTML), non come testo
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
  // VULN IDOR: il riferimento e' base64(id), manipolabile ri-codificando altri id
  const r = await fetch('/api/profile/'+utente.ref); const u = await r.json();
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
    # catalogo in sola lettura, parametrizzato (sicuro)
    c = _db()
    try:
        rows = c.execute("SELECT id,name,price,description,img FROM products").fetchall()
        return jsonify([dict(r) for r in rows])
    finally:
        c.close()

@app.route("/api/search")
def api_search():
    q = request.args.get("q", "")
    c = _db()
    try:
        # VULN: concatenazione diretta -> SQLi. 4 colonne selezionate, ma il client mostra solo
        # 'name': per esfiltrare va individuato il numero di colonne e piazzato il dato in 'name'
        # (es. ' UNION SELECT NULL, username||':'||password, NULL, NULL FROM users -- ).
        sql = ("SELECT id,name,price,description FROM products "
               "WHERE name LIKE '%" + q + "%'")
        rows = c.execute(sql).fetchall()
        return jsonify([dict(r) for r in rows])
    except Exception:
        # ERRORI SOPPRESSI: nessun messaggio d'errore in risposta -> niente info-disclosure,
        # la scoperta (numero colonne, dialetto) va fatta in modo BLIND (vuoto vs non vuoto).
        return jsonify([])
    finally:
        c.close()

@app.route("/api/login", methods=["POST"])
def api_login():
    d = _body()
    u = d.get("username", ""); p = d.get("password", "")
    # VULN: concatenazione diretta -> SQLi di autenticazione. La tautologia banale logga come
    # PRIMO utente (non admin): per l'admin serve un'iniezione mirata (es. ' OR is_admin=1 -- ).
    sql = ("SELECT id,username,is_admin FROM users "
           "WHERE username='" + u + "' AND password='" + p + "'")
    c = _db()
    try:
        row = c.execute(sql).fetchone()
    except Exception:
        return jsonify({"ok": False}), 401   # errori soppressi
    finally:
        c.close()
    if row:
        ref = base64.b64encode(str(row["id"]).encode()).decode()
        return jsonify({"ok": True, "id": row["id"], "ref": ref,
                        "username": row["username"], "is_admin": row["is_admin"]})
    return jsonify({"ok": False}), 401

@app.route("/api/profile/<ref>")
def api_profile(ref):
    # VULN IDOR: 'ref' e' solo base64 dell'id numerico; nessun controllo di proprieta'.
    # La query e' parametrizzata (niente SQLi qui): la falla e' l'autorizzazione mancante.
    try:
        uid = int(base64.b64decode(ref).decode())
    except Exception:
        return jsonify({"errore": "bad ref"}), 400
    c = _db()
    try:
        row = c.execute("SELECT id,username,email,telefono,is_admin FROM users WHERE id=?",
                        (uid,)).fetchone()
    finally:
        c.close()
    return (jsonify(dict(row)) if row else (jsonify({"errore": "not found"}), 404))

@app.route("/api/products/<int:pid>/reviews", methods=["GET", "POST"])
def api_reviews(pid):
    c = _db()
    try:
        if request.method == "POST":
            d = _body()
            autore = _sanifica(d.get("author", "anon"))
            testo = _sanifica(d.get("text", ""))   # filtro ingenuo e aggirabile
            c.execute("INSERT INTO reviews(product_id,author,text) VALUES(?,?,?)",
                      (pid, autore, testo))
            c.commit()
        rows = c.execute("SELECT author,text FROM reviews WHERE product_id=?", (pid,)).fetchall()
        return jsonify([dict(r) for r in rows])
    finally:
        c.close()

if __name__ == "__main__":
    _seed()
    app.run(port=5005, debug=False)
