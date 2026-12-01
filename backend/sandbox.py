# backend/sandbox.py
import subprocess

def esegui(codice: str, timeout: int = 90) -> str:
    """Esegue codice Python in un container Docker usa-e-getta, isolato dall'host."""
    try:
        res = subprocess.run(
            ["docker", "run", "--rm", "-i",
             "--add-host=host.docker.internal:host-gateway",
             "python:3.12-slim", "python", "-"],
            input=codice, capture_output=True, text=True, timeout=timeout,
        )
        return (res.stdout + res.stderr).strip()
    except subprocess.TimeoutExpired:
        return "sandbox: timeout (codice troppo lento)"
    except FileNotFoundError:
        return "sandbox: 'docker' non trovato (avvia Docker Desktop / integrazione WSL2)."
    except Exception as e:
        return f"sandbox: errore {e}"