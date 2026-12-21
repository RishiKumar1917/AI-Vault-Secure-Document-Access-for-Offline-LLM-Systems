"""Unified Entrypoint Launcher for the AI-Vault JavaScript Zero-Trust Console & FastAPI Gateway."""

import sys
from pathlib import Path

import uvicorn

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


def main() -> None:
    """Launch the FastAPI gateway serving the JavaScript Zero-Trust Web Console at http://127.0.0.1:8000."""
    uvicorn.run("gateway.api:app", host="127.0.0.1", port=8000, reload=False)


if __name__ == "__main__":
    main()
