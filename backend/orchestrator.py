import ast, json, re
from backend.agents import scanning_agent, reasoning_agent, exploit_agent, verifier_agent, assessor_agent
from backend import sandbox
from concurrent.futures import ThreadPoolExecutor
import html as _html, datetime
from backend.agents import report_agent

def _codice_valido(codice):
    try:
        ast.parse(codice); return True
    except SyntaxError:
        return False

# --- gestione delle IPOTESI di un vettore -----------------------------------
def _normalizza(v):
    # Garantisce che ogni vettore abbia una lista 'ipotesi' (retro-compatibile
    # col vecchio formato con vulnerabilita'/motivazione a livello alto).
    if not v.get("ipotesi"):
        v["ipotesi"] = [{"vulnerabilita": v.get("vulnerabilita", ""),
                         "motivazione": v.get("motivazione", "")}]
    return v

def _piano(v, idx):
    # Piano PULITO passato all'exploit agent per una singola ipotesi.
    ip = v["ipotesi"][idx]
    return {"endpoint": v.get("endpoint"), "method": v.get("method"),
            "params": v.get("params", []),
            "vulnerabilita": ip.get("vulnerabilita", ""),
            "motivazione": ip.get("motivazione", "")}

def _con_attiva(v, idx):
    # Vettore per il frontend/stato: tiene l'intera lista ipotesi + quale e'
    # attiva, e rispecchia a livello alto la vulnerabilita'/motivazione attive.
    ip = v["ipotesi"][idx]
    return dict(v, ipotesi_idx=idx,
                vulnerabilita=ip.get("vulnerabilita", ""),
                motivazione=ip.get("motivazione", ""))

def valuta_lezione(target, lezione):
    # Fase 2 del flusso WebGoat: ri-scansione mirata alla lezione scelta e stima
    # della risolvibilita' (Alta/Media/Bassa) di ciascun esercizio.
    superficie = scanning_agent.run(target, lezione)
    esercizi = [s for s in superficie.get("attack_surface", []) if isinstance(s, dict) and s.get("params")]
    val = assessor_agent.valuta(esercizi) if esercizi else {"esercizi": []}
    return {"lezione": lezione, "esercizi": val.get("esercizi", [])}

def analizza(target, lezione=None, endpoints=None):
    superficie = scanning_agent.run(target, lezione)
    print("\n=== SCANNING ===\n" + json.dumps(superficie, ensure_ascii=False, indent=2))

    # il cookie di sessione (se il target e' autenticato) viaggia a parte:
    # non va nel prompt del reasoning, solo nell'exploit.
    cookie = (superficie.get("session") or {}).get("cookie", "")

    surf = superficie.get("attack_surface", [])
    if endpoints:   # l'utente ha scelto uno/piu' esercizi specifici
        surf = [s for s in surf if isinstance(s, dict) and s.get("endpoint") in endpoints]
    piano = reasoning_agent.run({"attack_surface": surf})
    print("\n=== REASONING (vettori) ===\n" + json.dumps(piano, ensure_ascii=False, indent=2))

    vettori = [_normalizza(v) for v in piano.get("vettori", [])]
    for v in vettori:
        v["cookie"] = cookie   # viaggia col vettore: sopravvive al giro col frontend (retry)

    # genera il codice della PRIMA ipotesi di ogni vettore IN PARALLELO
    with ThreadPoolExecutor(max_workers=min(4, len(vettori) or 1)) as ex:
        codici = list(ex.map(
            lambda v: exploit_agent.genera(target, _piano(v, 0), cookie=cookie), vettori))

    attacchi = []
    for i, (v, codice) in enumerate(zip(vettori, codici), 1):
        n_ip = len(v["ipotesi"])
        print(f"\n=== CODICE VETTORE {i}/{len(vettori)} "
              f"({v['ipotesi'][0].get('vulnerabilita')}; {n_ip} ipotesi) ===\n" + codice)
        attacchi.append({"vettore": _con_attiva(v, 0), "codice": codice})
    return {"superficie": superficie, "attacchi": attacchi}


def esegui_selezionati(codici):
    risultati = []
    for i, codice in enumerate(codici, 1):
        r = _esegui_uno(codice)
        print(f"\n=== ESECUZIONE {i}/{len(codici)} -> {r['stato'].upper()} ===\n{r['output']}\nVERDETTO: {r['motivo']}")
        risultati.append(r)
    return {"risultati": risultati}

def _tronca_per_verifier(output, per_blocco=1500, massimo=12000):
    """Tronca OGNI blocco CONTROL/ATTACK singolarmente: nessun tentativo viene perso,
    ma i dump enormi non divorano i token (la prova decisiva sta sempre all'inizio del blocco)."""
    parti = re.split(r'(?m)^(=== (?:CONTROL|ATTACK|CONTROLLO|ATTACCO) ===)$', output)
    pezzi = []
    if parti and parti[0].strip():
        pezzi.append(parti[0])
    for k in range(1, len(parti), 2):
        marker = parti[k]
        corpo = parti[k + 1] if k + 1 < len(parti) else ""
        if len(corpo) > per_blocco:
            corpo = corpo[:per_blocco] + "\n...[blocco troncato]...\n"
        pezzi.append(marker + corpo)
    testo = "".join(pezzi)
    if len(testo) > massimo:
        testo = testo[:massimo] + "\n...[output troncato]..."
    return testo

def _esegui_uno(codice):
    # ERRORE dello strumento: rifiuto del modello o codice non valido
    if codice.strip().startswith("# No model generated"):
        return {"ok": False, "stato": "errore", "output": codice,
                "motivo": "No model produced attack code for this vector (refusal).", "dati": ""}
    if not _codice_valido(codice):
        return {"ok": False, "stato": "errore", "output": "Invalid Python code (syntax).",
                "motivo": "The generated code is not valid Python.", "dati": ""}
    output = sandbox.esegui(codice)
    try:
        v = verifier_agent.verifica(_tronca_per_verifier(output))  # il verifier riceve la versione cappata
        esito = v.get("esito") or ("breccia" if v.get("successo") else "nessuna")
        if esito not in ("breccia", "potenziale", "nessuna"):
            esito = "nessuna"
        return {"ok": esito == "breccia", "stato": esito, "output": output,
                "motivo": v.get("motivo", ""), "dati": v.get("dati", "")}
    except Exception as e:
        return {"ok": False, "stato": "errore", "output": output,
                "motivo": f"verifier error: {e}", "dati": ""}

def _tenta(target, vett, idx, feedback=None, contesto=None):
    piano = _piano(vett, idx)
    cookie = vett.get("cookie", "")
    codice = exploit_agent.genera(target, piano, feedback=feedback, cookie=cookie, contesto=contesto)
    r = _esegui_uno(codice)
    r["codice"] = codice
    r["vettore"] = _con_attiva(vett, idx)
    return r

def ritenta(target, elementi):
    risultati = []
    for i, el in enumerate(elementi, 1):
        vett = _normalizza(dict(el.get("vettore", {})))
        ipotesi = vett["ipotesi"]
        tried = vett.get("ipotesi_idx", 0)

        if tried + 1 < len(ipotesi):
            # Prova le ipotesi rimaste, fermandoti alla prima breccia. RETRY ADATTIVO: ogni
            # tentativo riceve l'ESITO reale del precedente (le prove del fallimento), cosi'
            # l'agente impara dall'errore -- backend/engine rivelato, formato rifiutato, numero
            # di colonne sbagliato, risposta inattesa -- e adatta la tecnica sull'ipotesi nuova.
            r = None
            prev_out = el.get("feedback") or ""              # output del tentativo gia' eseguito
            prev_vuln = ipotesi[tried].get("vulnerabilita", "")
            for idx in range(tried + 1, len(ipotesi)):
                cur_vuln = ipotesi[idx].get("vulnerabilita", "")
                fb = (f"The previous attempt (hypothesis '{prev_vuln}') was NOT confirmed.\n"
                      f"Its CONTROL/ATTACK output was:\n{(prev_out or '(no output)')[:2000]}\n"
                      f"Learn from WHY it failed -- an error revealing the backend/engine, a rejected "
                      f"input format, a wrong number of columns, an unexpected response -- and ADAPT "
                      f"your technique accordingly. You are now attempting a DIFFERENT vulnerability: "
                      f"{cur_vuln}.")
                r = _tenta(target, vett, idx, fb)
                print(f"\n=== RETRY {i} - hypothesis {idx+1}/{len(ipotesi)} -> {r['stato'].upper()} ==="
                      f"\n{r['output']}\nVERDICT: {r['motivo']}")
                if r["stato"] == "breccia":
                    break
                prev_out = r["output"]        # l'esito di questo tentativo guida il prossimo
                prev_vuln = cur_vuln
        else:
            # Ipotesi esaurite: correzione di PAYLOAD sull'ultima provata, con le prove del fallimento.
            r = _tenta(target, vett, tried, el.get("feedback"))
            print(f"\n=== RETRY {i} - payload fix on hypothesis {tried+1}/{len(ipotesi)} -> {r['stato'].upper()} ==="
                  f"\n{r['output']}\nVERDICT: {r['motivo']}")
        risultati.append(r)
    return {"risultati": risultati}

# --- RETRY TOTALE (cross-vettore): usa TUTTI i dati raccolti per adattare i vettori non brecciati
def _digest_globale(elementi, per_vettore=700, massimo=5000):
    """Digest compatto delle prove di OGNI vettore (le brecce portano gli indizi utili:
    id codificati, token, credenziali; i falliti portano i loro errori)."""
    pezzi = []
    for el in elementi:
        v = el.get("vettore") or {}
        out = (el.get("output") or "")[:per_vettore]
        pezzi.append(f"[endpoint {v.get('endpoint','?')} | vuln {v.get('vulnerabilita','?')} | "
                     f"esito {el.get('stato','?')}]\n{out}")
    return "\n\n".join(pezzi)[:massimo]

def ritenta_globale(target, elementi):
    """Passata finale, decisa dall'utente: per ogni vettore NON brecciato ritenta UNA volta,
    fornendo all'agente il contesto globale (i findings di tutti gli altri vettori)."""
    contesto = _digest_globale(elementi)
    risultati = []
    for i, el in enumerate(elementi, 1):
        if el.get("stato") == "breccia":
            # gia' brecciato: lascialo invariato (normalizzato per il frontend)
            risultati.append({"ok": True, "stato": "breccia",
                              "output": el.get("output", ""), "motivo": el.get("motivo", ""),
                              "dati": el.get("dati", ""), "codice": el.get("codice", ""),
                              "vettore": el.get("vettore", {})})
            continue
        vett = _normalizza(dict(el.get("vettore", {})))
        idx = vett.get("ipotesi_idx", 0)
        r = _tenta(target, vett, idx, feedback=el.get("output"), contesto=contesto)
        print(f"\n=== RETRY GLOBALE {i}/{len(elementi)} -> {r['stato'].upper()} ==="
              f"\n{r['output']}\nVERDICT: {r['motivo']}")
        risultati.append(r)
    return {"risultati": risultati}

#generazione del report di remediation
def _badge(stato):
    col = {"breccia":"#1a7f37","potenziale":"#3b82f6","errore":"#b42318"}.get(stato, "#9a6700")
    lab = {"breccia":"BRECCIA","potenziale":"POTENZIALE","errore":"ERRORE"}.get(stato, "NESSUNA BRECCIA")
    return f'<span style="background:{col};color:#fff;padding:2px 8px;border-radius:6px;font-size:12px">{lab}</span>'


def _costruisci_html(target, risultati, remediation):
    if not isinstance(remediation, list): remediation = []
    e = _html.escape
    oggi = datetime.datetime.now().strftime("%d/%m/%Y %H:%M")
    conta = {}
    for r in risultati:
        conta[r.get("stato","")] = conta.get(r.get("stato",""), 0) + 1
    riepilogo = " · ".join(f"{k}: {v}" for k, v in conta.items()) or "nessun esito"
    righe = []
    for i, r in enumerate(risultati):
        v = r.get("vettore") or {}
        rem = remediation[i] if (i < len(remediation) and isinstance(remediation[i], dict)) else {}
        out = (r.get("output") or "")[:2500]
        righe.append(f"""
        <section class="finding">
          <h3>{e(v.get('vulnerabilita','(vettore)'))} {_badge(r.get('stato',''))}</h3>
          <p class="meta"><b>Endpoint:</b> {e(v.get('endpoint','') or '-')} &nbsp; <b>Metodo:</b> {e(v.get('method','') or '-')}</p>
          <p><b>Verdetto:</b> {e(r.get('motivo',''))}</p>
          {('<p><b>Dati estratti:</b> <code>'+e(r.get('dati',''))+'</code></p>') if r.get('dati') else ''}
          <details open><summary>Evidenza (controllo vs attacco)</summary><pre>{e(out)}</pre></details>
          <div class="rem"><h4>Remediation</h4>
            <p>{e(rem.get('spiegazione',''))}</p>
            <p><b>Raccomandazione:</b> {e(rem.get('rimedio',''))}</p>
            {('<pre class="code">'+e(rem.get('esempio',''))+'</pre>') if rem.get('esempio') else ''}
          </div>
        </section>""")
    return f"""<!doctype html><html lang="it"><head><meta charset="utf-8"><title>Vexel — Report</title>
<style>
  body{{font-family:system-ui,Segoe UI,Roboto,sans-serif;color:#1a1a1a;max-width:860px;margin:30px auto;padding:0 20px;line-height:1.5}}
  h1{{margin:0}} .sub{{color:#666;margin:4px 0 18px}}
  .finding{{border:1px solid #e3e3e3;border-radius:10px;padding:16px 18px;margin:16px 0}}
  .meta{{color:#555}}
  pre{{background:#f6f6f6;border:1px solid #e3e3e3;border-radius:8px;padding:10px;overflow:auto;white-space:pre-wrap;font-size:12px}}
  .rem{{background:#f0f7ff;border:1px solid #cfe3ff;border-radius:8px;padding:10px 14px;margin-top:10px}}
  .code{{background:#0f1221;color:#e8ebf5}}
</style></head><body>
  <h1>Vexel — Report di Penetration Test</h1>
  <p class="sub"><b>Target:</b> {e(target)} &nbsp;·&nbsp; <b>Data:</b> {oggi} &nbsp;·&nbsp; <b>Esiti:</b> {e(riepilogo)}</p>
  <p class="sub">Test autorizzato su bersaglio di proprietà / laboratorio didattico.</p>
  {''.join(righe)}
  <p class="sub" style="margin-top:24px">Generato automaticamente da Vexel · Break · Verify · Advise</p>
  <script>window.onload=function(){{setTimeout(function(){{window.print();}},400);}}</script>
</body></html>"""

def genera_report(target, risultati):
    findings = [{"endpoint": (r.get("vettore") or {}).get("endpoint",""),
                 "classe": (r.get("vettore") or {}).get("vulnerabilita",""),
                 "stato": r.get("stato","")} for r in risultati]
    rem = report_agent.genera_remediation(findings)
    return {"html": _costruisci_html(target, risultati, rem)}

def genera_report_pdf(target, risultati):
    findings = [{"endpoint": (r.get("vettore") or {}).get("endpoint",""),
                 "classe": (r.get("vettore") or {}).get("vulnerabilita",""),
                 "stato": r.get("stato","")} for r in risultati if isinstance(r, dict)]
    rem = report_agent.genera_remediation(findings)
    from backend.report_pdf import generate_report_pdf
    return generate_report_pdf(target, risultati, rem)