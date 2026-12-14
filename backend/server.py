from pathlib import Path
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel
from backend import orchestrator
from backend.agents import scanning_agent
from fastapi.staticfiles import StaticFiles

app = FastAPI(title="Vexel")
FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


class RunRequest(BaseModel):
    target: str
    lezione: str | None = None
    endpoints: list[str] | None = None

class ExecRequest(BaseModel):
    codici: list[str]

class RetryRequest(BaseModel):
    target: str
    ritenta: list[dict]

class RetryGlobaleRequest(BaseModel):
    target: str
    elementi: list[dict]

class LessonsRequest(BaseModel):
    target: str

class AssessRequest(BaseModel):
    target: str
    lezione: str

class ReportRequest(BaseModel):
    target: str
    risultati: list[dict]

@app.get("/", response_class=HTMLResponse)
def index():
    return (FRONTEND_DIR / "index.html").read_text(encoding="utf-8")

@app.post("/lessons")
def lessons(req: LessonsRequest):
    # Fase 1: elenco lezioni del bersaglio (vuoto se non e' WebGoat -> niente picker).
    try:
        return {"lezioni": scanning_agent.lezioni_disponibili(req.target)}
    except Exception as e:
        return {"errore": str(e)}

@app.post("/assess")
def assess(req: AssessRequest):
    # Fase 2: scansione mirata alla lezione + stima di risolvibilita' per esercizio.
    try:
        return orchestrator.valuta_lezione(req.target, req.lezione)
    except Exception as e:
        return {"errore": str(e)}

@app.post("/run")
def run(req: RunRequest):
    try:
        return orchestrator.analizza(req.target, req.lezione, req.endpoints)
    except Exception as e:
        return {"errore": str(e)}

@app.post("/execute")
def execute(req: ExecRequest):
    try:
        return orchestrator.esegui_selezionati(req.codici)
    except Exception as e:
        return {"errore": str(e)}

@app.post("/retry")
def retry(req: RetryRequest):
    try:
        return orchestrator.ritenta(req.target, req.ritenta)
    except Exception as e:
        return {"errore": str(e)}

@app.post("/retry_globale")
def retry_globale(req: RetryGlobaleRequest):
    try:
        return orchestrator.ritenta_globale(req.target, req.elementi)
    except Exception as e:
        return {"errore": str(e)}


@app.post("/report")
def report(req: ReportRequest):
    try:
        data = orchestrator.genera_report_pdf(req.target, req.risultati)
        return Response(content=bytes(data), media_type="application/pdf",
                        headers={"Content-Disposition": 'attachment; filename="vexel_report.pdf"'})
    except Exception as e:
        return {"errore": str(e)}