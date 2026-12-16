"""
ScamShield entry point.

Run locally with:
    python run.py

Then open: http://127.0.0.1:5000/
The server binds to 127.0.0.1 (local machine only) and must NOT be exposed to
the public internet.
"""
from __future__ import annotations

import os

from app import create_app

app = create_app()

if __name__ == "__main__":
    debug_mode = os.environ.get("FLASK_DEBUG", "0") == "1"
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="127.0.0.1", port=port, debug=debug_mode)
