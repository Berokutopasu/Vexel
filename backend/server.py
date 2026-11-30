# backend/server.py
from pathlib import Path
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from backend.agents import scanning_agent

app = FastAPI(title="AI Pentest Agent")
FRONTEND = Path(__file__).resolve().parent.parent / "frontend" / "index.html"

class ScanRequest(BaseModel):
    target: str

@app.get("/", response_class=HTMLResponse)
def index():
    return FRONTEND.read_text(encoding="utf-8")

@app.post("/scan")
def scan(req: ScanRequest):
    try:
        return scanning_agent.run(req.target)
    except Exception as e:
        return {"errore": str(e)}