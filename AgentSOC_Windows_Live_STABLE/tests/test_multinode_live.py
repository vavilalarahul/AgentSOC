import json
import pytest
from api.main import app, connected_nodes, nodes_lock


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as c:
        yield c


def test_multinode_ingest_and_fleet_discovery(client):
    with nodes_lock:
        connected_nodes.clear()

    # 1. Send heartbeat from Laptop-Alice
    resp = client.post("/api/live/ingest", json={
        "node_id": "LAPTOP-ALICE",
        "node_ip": "192.168.1.102",
        "channel": "Security+System+Application+PowerShell",
        "user": "alice",
        "events": [],
    })
    assert resp.status_code == 200
    assert resp.get_json()["status"] == "ok"

    # 2. Check /api/live/nodes reports LAPTOP-ALICE
    resp = client.get("/api/live/nodes")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["total_nodes"] == 1
    assert data["nodes"][0]["node_id"] == "LAPTOP-ALICE"
    assert data["nodes"][0]["status"] == "ONLINE"
    assert data["nodes"][0]["node_ip"] == "192.168.1.102"

    # 3. Ingest an authentication failure event from LAPTOP-ALICE
    resp = client.post("/api/live/ingest", json={
        "node_id": "LAPTOP-ALICE",
        "node_ip": "192.168.1.102",
        "channel": "Security",
        "user": "alice",
        "events": [{
            "time_raw": "100",
            "timestamp": "2026-09-29T12:00:00Z",
            "user": "alice",
            "source": "LAPTOP-ALICE",
            "target": "LAPTOP-ALICE",
            "event_type": "Windows Authentication Failure",
            "action": "login",
            "outcome": "failure",
            "event_id": 4625,
            "channel": "Security",
        }],
    })
    assert resp.status_code == 200
    assert resp.get_json()["ingested"] == 1

    # 4. Check that node event count increased
    resp = client.get("/api/live/nodes")
    assert resp.get_json()["nodes"][0]["event_count"] >= 1
