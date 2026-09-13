"""
AgentSOC Root Entrypoint.
Starts the AgentSOC Dashboard API and Web UI.

Usage:
    python main.py
    or
    python api/main.py
"""

import os
import sys

PROJECT_ROOT = os.path.abspath(os.path.dirname(__file__))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from api.main import app

if __name__ == "__main__":
    print("=" * 60)
    print("  🚀 AgentSOC Multi-Layer Agentic AI Platform Started")
    print("  🌐 Dashboard UI: http://127.0.0.1:5000")
    print("=" * 60)
    app.run(
        host="0.0.0.0",
        port=5000,
        debug=True,
    )
