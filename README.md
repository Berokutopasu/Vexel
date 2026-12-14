# Vexel

![Python](https://img.shields.io/badge/Python-3.12-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-backend-009688)
![Docker](https://img.shields.io/badge/Docker-sandbox-2496ED)
![LLM](https://img.shields.io/badge/LLM-Groq-f55036)
![Uso](https://img.shields.io/badge/uso-didattico-orange)

> **Break · Verify · Advise** — penetration testing autonomo assistito da Large Language Model.

**Vexel** è uno strumento di penetration testing autonomo che, dato un bersaglio *autorizzato*, ne analizza la superficie d'attacco, individua le possibili vulnerabilità, genera ed esegue il codice d'exploit in una **sandbox isolata** e verifica in modo **indipendente** se l'attacco ha davvero prodotto una compromissione, producendo infine un report con prove e indicazioni di remediation.

A differenza di molti strumenti che si appoggiano a framework di orchestrazione di agenti, Vexel costruisce l'intera catena **da zero**: scanning → reasoning → exploit → verifier, più due agenti di supporto (*assessor* e *report*), coordinati da un orchestratore centrale e con l'**operatore umano nel ciclo** nei punti critici.

Progetto per il corso di **Network Security** (Università di Napoli Federico II) — Carmine Bellotti, matr. M63001742.

---

## ⚠️ Uso autorizzato

Vexel genera ed esegue codice d'attacco. Va impiegato **esclusivamente** su bersagli di **tua proprietà** o per cui disponi di **autorizzazione esplicita**, in locale e su rete isolata (laboratori propri, OWASP WebGoat/DVWA). L'uso contro sistemi terzi senza consenso è illegale e non è lo scopo di questo progetto.

---

## Panoramica dell'architettura

```
┌───────────────────────────────────────────────┐
│                  Frontend web                  │
│            (HTML / CSS / JavaScript)           │
│   superficie · gate di revisione · risultati   │
└────────────────────┬──────────────────────────┘
                     │ HTTP (127.0.0.1:8000)
┌────────────────────▼──────────────────────────┐
│                Backend FastAPI                 │
│      /run · /execute · /retry · /lessons …     │
│                      │                         │
│                 Orchestratore                  │
│    (coordina gli agenti, retry, verdetti)      │
└───┬──────────┬───────────┬──────────┬──────────┘
    │          │           │          │
    ▼          ▼           ▼          ▼
 Scanning   Reasoning    Exploit    Verifier        ← catena principale
 nmap+web+   sink →       codice     esito a
 JS+headless ipotesi      d'attacco  4 stati
    │                        │          │
    │       Assessor · Report (agenti di supporto)
    ▼                        ▼
 model.py (Groq)         Sandbox Docker
 rotazione               container
 modelli/chiavi          usa-e-getta
```

L'architettura è organizzata su **quattro livelli**: *presentazione* (frontend), *applicazione* (backend FastAPI + orchestratore), *agenti* (i componenti specializzati) e *infrastruttura* (accesso ai modelli e sandbox Docker). Ogni agente ha una sola responsabilità e comunica con gli altri tramite strutture dati ben definite: chi sceglie l'attacco non è chi lo giudica, e chi genera il codice non decide se ha avuto successo.

---

## Requisiti

- **Python** 3.12
- **nmap** — scansione di rete
- **Docker** — sandbox d'esecuzione e, volendo, i benchmark WebGoat/DVWA
- Ambiente **WSL2** (o Linux)
- Una o più chiavi API **Groq** — account gratuito su [console.groq.com](https://console.groq.com)

---

## Installazione e avvio

### 1. Clona il repository

```bash
git clone <repository-url>
cd Vexel
```

### 2. Ambiente virtuale e dipendenze

```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
playwright install chromium        # browser headless per lo scanning dinamico
```

### 3. Configura le chiavi

Crea un file `.env` nella radice del progetto (**non versionato**):

```env
GROQ_API_KEYS=gsk_chiave1,gsk_chiave2
```

Più chiavi separate da virgola abilitano la **rotazione automatica** sui limiti di rate. Per i benchmark WebGoat, aggiungi le credenziali della palestra:

```env
WEBGOAT_USER=utente
WEBGOAT_PASS=password
```

### 4. Avvia il backend

```bash
uvicorn backend.server:app --reload
```

Il backend serve anche il frontend statico: a server avviato, apri **http://127.0.0.1:8000**.

Per provare lo strumento in locale, avvia in parallelo uno dei laboratori (es. `python lab/lab5.py`) oppure WebGoat via Docker, e indicane l'URL nell'interfaccia.

---

## Utilizzo

1. Inserisci l'URL di un bersaglio **autorizzato** e avvia l'analisi.
2. Vexel scansiona la superficie e propone i vettori con le relative ipotesi.
3. **Gate di revisione**: rivedi/modifica il codice generato e seleziona gli attacchi da eseguire. *Nessun codice viene eseguito senza il tuo consenso.*
4. Il codice viene eseguito in sandbox e il verifier classifica ogni esito.
5. Consulta risultati e prove; se un vettore non va a segno puoi **ritentare** (ipotesi successiva o correzione del payload).
6. Scarica il **report PDF** con esiti, prove e remediation.

Se il bersaglio è **WebGoat**, compare un passaggio aggiuntivo *a monte*: Vexel elenca le lezioni, un agente *assessor* stima la risolvibilità di ciascun esercizio (bande Alta/Media/Bassa) e tu selezioni fino a quattro esercizi da attaccare.

---

## Come funziona

Vexel elabora ogni bersaglio lungo una pipeline lineare in cui ciascun agente arricchisce l'output del precedente.

### Endpoint del backend

| Endpoint | Metodo | Scopo |
|----------|--------|-------|
| `/` | GET | Serve l'interfaccia web (frontend statico) |
| `/lessons` | POST | Elenca le lezioni del bersaglio (solo WebGoat; vuoto altrimenti → niente picker) |
| `/assess` | POST | Scansione mirata di una lezione + stima di risolvibilità per esercizio |
| `/run` | POST | Avvia l'analisi: scanning → reasoning → generazione degli exploit |
| `/execute` | POST | Esegue in sandbox i codici selezionati e li fa verificare |
| `/retry` | POST | Ritenta i vettori non riusciti (ipotesi successiva **adattiva**, con le prove del fallimento / correzione del payload) |
| `/retry_globale` | POST | Ritentativo totale **cross-vettore**: riusa i dati raccolti da tutti i vettori per adattare quelli non riusciti |
| `/report` | POST | Genera il report PDF scaricabile |

### Scanning — ricognizione a tre sensori

- **nmap**: porte, servizi e versioni.
- **Enumerazione statica** (BeautifulSoup): form, campi, parametri, link, risorse e commenti HTML.
- **Esplorazione dinamica** (Playwright, browser headless): esegue il JavaScript, intercetta le chiamate XHR/fetch e legge il **sorgente JS** per ricostruire gli endpoint delle API (incluse le concatenazioni, es. `'/api/users/'+id` → `/api/users/<id>`). Su WebGoat effettua anche il login e propaga il cookie di sessione.

Le informazioni vengono fuse in una **mappa strutturata della superficie d'attacco** (porta, servizio, versione, endpoint, metodo, parametri, candidati di vulnerabilità).

### Reasoning — ragionamento sul sink

Per ogni punto d'ingresso il modello deduce *dove finisce* il valore (query, percorso di file, comando di sistema, template, richiesta di rete, identificatore di risorsa…) e solo da lì ricava le classi di vulnerabilità plausibili, producendo una **lista di ipotesi** (1–3) ordinate per probabilità. Questo evita l'ancoraggio a vulnerabilità "di moda".

### Exploit — raccolta di prove, non giudizio

Riceve un singolo vettore e genera uno script Python (sola libreria standard) che esegue una richiesta di **controllo** (input innocuo) e una o più d'**attacco**, stampandone l'output in un formato fisso (`=== CONTROL ===` / `=== ATTACK ===`). L'agente costruisce i payload da sé, senza che gli vengano forniti; non decide il successo.

### Sandbox — esecuzione isolata

Lo script gira in un **container Docker usa-e-getta** (`python:3.12-slim`), senza accesso al filesystem dell'host; un timeout interrompe gli attacchi "appesi" e permette di distinguere un *errore dello strumento* da un attacco fallito.

### Verifier — giudizio indipendente a quattro stati

Legge controllo e attacco affiancati ed emette un verdetto **severo**: una semplice differenza non basta, serve la prova di un impatto reale. Classifica in **breccia**, **breccia potenziale** o **nessuna breccia**; il quarto stato, **errore dello strumento**, è assegnato dall'orchestratore. Sul benchmark WebGoat affianca a questo giudizio un **oracolo deterministico** (`lessonCompleted`).

### Livello modelli — robustezza

```
richiesta
   ↓
model.py  →  for modello in [gpt-oss-120b, qwen3.8-27b, gpt-oss-20b]
                for chiave in [k1, k2, …]
                   ├─ risposta utile        → restituisci
                   ├─ rifiuto               → prova il successivo
                   └─ rate limit / errore   → prova il successivo
```

Tutte le chiamate passano da `model.py`, che ruota in cascata **modelli** e **chiavi** e tronca l'output inviato al verifier per rispettare i limiti di token (TPM).

### Pipeline completa

```
URL bersaglio
     ↓
Scanning  → mappa della superficie d'attacco
     ↓
Reasoning → vettori + ipotesi (ragionamento sul sink)
     ↓
[GATE 1]  revisione/modifica del codice e selezione
     ↓
Exploit   → script Python (controllo + attacco)
     ↓
Sandbox   → esecuzione isolata (Docker)
     ↓
Verifier  → breccia / potenziale / nessuna  (+ errore dall'orchestratore)
     ↓
[GATE 2]  ritentativo su esito negativo (ipotesi successiva → fix del payload)
     ↓
Report    → PDF con prove e remediation
```

---

## Struttura del progetto

```
Vexel/
├── backend/
│   ├── server.py          # app FastAPI: endpoint HTTP e serving del frontend
│   ├── orchestrator.py    # coordina gli agenti, il parallelismo e il ciclo di retry
│   ├── sandbox.py         # esecuzione in container Docker isolato
│   ├── model.py           # accesso ai modelli Groq (rotazione, fallback, troncamento)
│   ├── report_pdf.py      # generazione del report PDF (fpdf2)
│   └── agents/
│       ├── scanning_agent.py    # ricognizione: nmap + statico + browser headless
│       ├── reasoning_agent.py   # ragionamento sul sink e ipotesi multiple
│       ├── exploit_agent.py     # generazione del codice d'attacco
│       ├── verifier_agent.py    # giudizio indipendente + oracolo WebGoat
│       ├── assessor_agent.py    # supporto: stima di risolvibilità (WebGoat)
│       └── report_agent.py      # supporto: indicazioni di remediation
├── frontend/              # interfaccia statica (index.html, app.js, style.css)
├── lab/                   # laboratori Flask vulnerabili (lab0–lab5, ShopNet = lab5)
├── requirements.txt
└── .env                   # chiavi API e credenziali (non versionato)
```

---

## Laboratori di prova

Piccole applicazioni Flask volutamente vulnerabili, in ascolto sulle porte 5000–5005, di complessità crescente:

| Lab | Porta | Vulnerabilità |
|-----|-------|---------------|
| `lab0` | 5000 | SQL injection (login) |
| `lab1` | 5001 | SQL injection (bypass + UNION), information disclosure |
| `lab2` | 5002 | OS command injection, reflected XSS |
| `lab3` | 5003 | Path traversal, IDOR |
| `lab4` | 5004 | SQLi + command injection + path traversal + SSTI |
| `lab5` (ShopNet) | 5005 | SQLi, bypass auth, IDOR, stored XSS — SPA con API JSON |

A questi si affiancano i benchmark pubblici **OWASP WebGoat** e **DVWA**, eseguiti in locale via Docker.

---

## Stack tecnologico

| Categoria | Tecnologia | Scopo |
|-----------|-----------|-------|
| Linguaggio | Python 3.12 | backend, agenti e laboratori |
| Web framework | FastAPI | endpoint HTTP e serving del frontend |
| Server ASGI | Uvicorn | esecuzione dell'applicazione |
| Scansione di rete | nmap | porte, servizi, versioni |
| Enumerazione statica | BeautifulSoup | parsing dell'HTML |
| Browser headless | Playwright | esplorazione dinamica, XHR, login |
| Sandbox | Docker | esecuzione isolata del codice d'attacco |
| Inferenza LLM | API Groq | modelli open-weight (gpt-oss, qwen) |
| Report | fpdf2 | generazione del PDF |
| Configurazione | python-dotenv | caricamento delle variabili d'ambiente |
| Frontend | HTML / CSS / JavaScript | interfaccia dell'operatore |
| Laboratori | Flask | applicazioni bersaglio vulnerabili |
| Ambiente | WSL2 | esecuzione locale |

I modelli interrogati, in ordine d'impiego, sono `openai/gpt-oss-120b` (primario), `qwen/qwen3.8-27b` e `openai/gpt-oss-20b`: eterogenei per fornitore e architettura, così che se uno rifiuta o è saturo un altro possa rispondere.

---

## Scelte di design

**Perché costruire l'orchestrazione da zero?**
Rinunciare a framework come LangGraph o CrewAI ha permesso di capire a fondo e controllare in dettaglio ogni fase della catena, a costo di scrivere l'orchestrazione a mano.

**Perché un verifier indipendente?**
Separare chi costruisce l'attacco da chi lo giudica riduce il bias: il verdetto non è influenzato da chi ha scritto il payload.

**Perché il metodo differenziale?**
Confrontare una richiesta di controllo con una d'attacco misura il successo come *scostamento provato* dal comportamento normale, non in assoluto, abbattendo i falsi positivi.

**Perché un esito a quattro stati?**
Distinguere una *breccia* certa da una *breccia potenziale* (indizio da confermare) e da un *errore dello strumento* evita che un malfunzionamento venga scambiato per un risultato di sicurezza.

**Perché Groq?**
Inferenza molto veloce via API e modelli open-weight, senza bisogno di una GPU dedicata: coerente con il vincolo di portabilità (esecuzione locale su WSL2).

**Perché la sandbox Docker?**
Il codice d'attacco è generato da un LLM: eseguirlo in un container usa-e-getta, senza accesso all'host, è la barriera di isolamento che rende l'operazione sicura.

---

## Limiti noti

L'esito di uno stesso vettore può variare tra esecuzioni, perché il codice d'attacco è generato da un LLM; il *ritentativo* mitiga la variabilità conservando l'esito migliore. La copertura dipende dall'approccio black-box: restano fuori portata gli endpoint raggiungibili solo tramite flussi autenticati su bersagli di cui non si hanno le credenziali — Vexel **non tenta login** su bersagli arbitrari (lo fa solo su WebGoat). Alcune classi non lasciano prove osservabili via sole risposte HTTP (es. una XSS stored) e vengono prudentemente classificate come *potenziali*.

---

