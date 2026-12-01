from pathlib import Path
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from backend import orchestrator
from fastapi.staticfiles import StaticFiles

app = FastAPI(title="Vexel")
FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


class RunRequest(BaseModel):
    target: str

class ExecRequest(BaseModel):
    codici: list[str]

class RetryRequest(BaseModel):
    target: str
    ritenta: list[dict]
    
@app.get("/", response_class=HTMLResponse)
def index():
    return (FRONTEND_DIR / "index.html").read_text(encoding="utf-8")

@app.post("/run")
def run(req: RunRequest):
    try: return orchestrator.analizza(req.target)
    except Exception as e: return {"errore": str(e)}

@app.post("/execute")
def execute(req: ExecRequest):
    try: return orchestrator.esegui_selezionati(req.codici)
    except Exception as e: return {"errore": str(e)}



@app.post("/retry")
def retry(req: RetryRequest):
    try:
        return orchestrator.ritenta(req.target, req.ritenta)
    except Exception as e:
        return {"errore": str(e)}