"""
AgentSOC Dashboard API

Start:
    python api/main.py

Open:
    http://127.0.0.1:5000
"""

from __future__ import annotations

import os
import sys
import traceback

from flask import (
    Flask,
    jsonify,
    request,
    send_from_directory,
)

PROJECT_ROOT = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        "..",
    )
)

if PROJECT_ROOT not in sys.path:
    sys.path.insert(
        0,
        PROJECT_ROOT,
    )

from perception.lanl_pipeline import LANLSession
from reasoning.pipeline import run_reasoning



FRONTEND = os.path.join(
    PROJECT_ROOT,
    "frontend",
)


app = Flask(__name__)

session = None


# ---------------------------------------------------------------
# FRONTEND
# ---------------------------------------------------------------

@app.route("/")
def index():

    return send_from_directory(
        FRONTEND,
        "index.html",
    )


# ---------------------------------------------------------------
# START
# ---------------------------------------------------------------

@app.route(
    "/api/start",
    methods=["POST"],
)
def start():

    global session

    try:

        data = request.get_json(
            force=True
        ) or {}

        auth_source = (
            data.get("auth_source")
            or data.get("source")
            or ""
        ).strip()

        redteam_source = (
            data.get("redteam_source")
            or data.get("redteam")
            or ""
        ).strip() or None

        # --------------------------------------------------------
        # IMPORTANT:
        #
        # This is the END TIME from the beginning of auth.txt.
        #
        # 100  -> 0..100
        # 500  -> 0..500
        # 1000 -> 0..1000
        # --------------------------------------------------------

        end_time = int(
            data.get(
                "time_slice",
                500,
            )
        )

        if not auth_source:

            return jsonify(
                {
                    "error":
                        "auth_source is required"
                }
            ), 400

        if end_time < 0:

            return jsonify(
                {
                    "error":
                        "time_slice must be >= 0"
                }
            ), 400

        # Close previous session
        if session is not None:

            try:
                session.close()
            except Exception:
                pass

        # NEW SESSION = START FROM BEGINNING
        session = LANLSession(
            auth_source=auth_source,
            redteam_source=redteam_source,
            end_time_sec=end_time,
        )

        return jsonify(
            {
                "status":
                    "started",

                "time_range":
                    {
                        "start": 0,
                        "end": end_time,
                    },
            }
        )

    except Exception as exc:

        traceback.print_exc()

        return jsonify(
            {
                "error":
                    str(exc)
            }
        ), 500


# ---------------------------------------------------------------
# LOAD SLICE
# ---------------------------------------------------------------

@app.route(
    "/api/load_slice",
    methods=["POST"],
)
@app.route(
    "/api/slice",
    methods=["POST"],
)
def load_slice():

    global session

    if session is None:

        return jsonify(
            {
                "error":
                    "Start the pipeline first."
            }
        ), 400

    try:

        result = session.load_slice()

        return jsonify(
            result
        )

    except Exception as exc:

        traceback.print_exc()

        return jsonify(
            {
                "error":
                    str(exc)
            }
        ), 500


# ---------------------------------------------------------------
# EIO DETAIL
# ---------------------------------------------------------------

@app.route(
    "/api/eio/<incident_id>"
)
def get_eio(incident_id):

    if session is None:

        return jsonify(
            {
                "error":
                    "No active session."
            }
        ), 400

    result = session.get_eio(
        incident_id
    )

    if result is None:

        return jsonify(
            {
                "error":
                    "EIO not found."
            }
        ), 404

    return jsonify(
        result
    )


# ---------------------------------------------------------------
# REASONING DETAIL
# ---------------------------------------------------------------

@app.route(
    "/api/reason/<incident_id>"
)
def get_reasoning(incident_id):

    if session is None:

        return jsonify(
            {
                "error":
                    "No active session."
            }
        ), 400

    target_eio = None
    for eio in session.all_eios:
        if eio.get("incident_id") == incident_id:
            target_eio = eio
            break

    if target_eio is None:

        return jsonify(
            {
                "error":
                    "EIO not found."
            }
        ), 404

    try:
        reasoning_output = run_reasoning(target_eio)
        return jsonify(
            reasoning_output.model_dump()
        )
    except Exception as exc:
        traceback.print_exc()
        return jsonify(
            {
                "error":
                    str(exc)
            }
        ), 500



# ---------------------------------------------------------------
# IKS
# ---------------------------------------------------------------

@app.route("/api/iks")
def get_iks():

    if session is None:

        return jsonify(
            {
                "error":
                    "No active session."
            }
        ), 400

    return jsonify(
        session.get_iks()
    )


# ---------------------------------------------------------------
# RESET
# ---------------------------------------------------------------

@app.route(
    "/api/reset",
    methods=["POST"],
)
def reset():

    global session

    if session is not None:

        try:
            session.close()
        except Exception:
            pass

    session = None

    return jsonify(
        {
            "status":
                "reset"
        }
    )


# ---------------------------------------------------------------
# RUN
# ---------------------------------------------------------------

if __name__ == "__main__":

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=True,
    )