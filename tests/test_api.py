# Added 2026-12-09 with AI assistance (Claude Code).
import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402

from cybersentinel.analyzer import ThreatAnalyzer  # noqa: E402
from cybersentinel.api import create_app  # noqa: E402
from cybersentinel.config import Settings  # noqa: E402
from cybersentinel.notifier import AlertNotifier  # noqa: E402


class RecordingNotifier(AlertNotifier):
    calls: list = []

    def notify(self, threat_input, verdict) -> None:  # type: ignore[override]
        RecordingNotifier.calls.append((threat_input.raw_text, verdict.severity))
        super().notify(threat_input, verdict)


@pytest.fixture()
def client(tmp_path):
    RecordingNotifier.calls = []
    settings = Settings(alert_threshold="HIGH")  # no Bedrock, no SNS
    app = create_app(
        tmp_path / "test.db",
        settings=settings,
        analyzer=ThreatAnalyzer(),
        notifier_factory=RecordingNotifier,
    )
    with TestClient(app) as test_client:
        yield test_client
    app.state.store.close()


def _ev(raw: str, source: str = "github", query: str = "acme") -> dict:
    return {"source": source, "query": query, "raw_text": raw}


def test_health_reports_empty_store(client) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"ok": True, "events_stored": 0}


def test_ingest_analyzes_and_persists(client) -> None:
    response = client.post("/events", json={"events": [_ev("BEGIN RSA PRIVATE KEY")]})
    assert response.status_code == 200
    body = response.json()
    assert body["inserted"] == 1
    result = body["results"][0]
    assert result["status"] == "inserted"
    assert result["verdict"]["severity"] == "CRITICAL"
    assert result["verdict"]["is_threat"] is True

    stored = client.get(f"/events/{result['id']}").json()
    assert stored["raw_text"] == "BEGIN RSA PRIVATE KEY"
    assert stored["threat_type"] == "Private_Key_Leak"
    assert RecordingNotifier.calls == [("BEGIN RSA PRIVATE KEY", "CRITICAL")]


def test_duplicates_in_batch_and_across_requests_are_not_reanalyzed(client) -> None:
    batch = {"events": [_ev("ghp_abc"), _ev("ghp_abc  "), _ev("ghp_abc", source="GitHub")]}
    first = client.post("/events", json=batch).json()
    assert first["received"] == 3
    assert first["unique_in_batch"] == 1
    assert first["inserted"] == 1
    assert first["results"][0]["seen_count"] == 3

    second = client.post("/events", json={"events": [_ev("ghp_abc")]}).json()
    assert second["inserted"] == 0
    assert second["results"][0]["status"] == "duplicate"
    assert second["results"][0]["seen_count"] == 4
    assert client.get("/health").json()["events_stored"] == 1
    assert len(RecordingNotifier.calls) == 1  # alert sent once, not per duplicate


def test_top_alerts_ranks_and_hides_raw_text(client) -> None:
    client.post(
        "/events",
        json={
            "events": [
                _ev("example api_key=dummy"),  # benign -> not an alert
                _ev("config api_key=1"),        # MEDIUM
                _ev("ghp_token1"),              # HIGH
                _ev("AWS_SECRET_ACCESS_KEY=x"), # CRITICAL
                _ev("password=hunter2"),        # HIGH
                _ev("password=hunter2"),        # duplicate -> seen_count 2
            ]
        },
    )
    response = client.get("/alerts/top", params={"k": 3})
    assert response.status_code == 200
    alerts = response.json()["alerts"]
    assert [a["severity"] for a in alerts] == ["CRITICAL", "HIGH", "HIGH"]
    assert alerts[1]["threat_type"] == "Credential_Leak"  # seen twice beats ghp_ seen once
    assert all("raw_text" not in a for a in alerts)

    all_alerts = client.get("/alerts/top", params={"k": 100}).json()["alerts"]
    assert len(all_alerts) == 4


def test_top_alerts_on_empty_store(client) -> None:
    assert client.get("/alerts/top").json() == {"k": 5, "alerts": []}


@pytest.mark.parametrize("k", [0, -1, 101, "abc"])
def test_top_alerts_rejects_bad_k(client, k) -> None:
    assert client.get("/alerts/top", params={"k": k}).status_code == 422


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"events": []},
        {"events": [{"source": "", "query": "q", "raw_text": "x"}]},
        {"events": [{"source": "github", "raw_text": "x"}]},
        {"events": "not-a-list"},
    ],
)
def test_ingest_rejects_invalid_payloads(client, payload) -> None:
    assert client.post("/events", json=payload).status_code == 422


def test_unknown_event_returns_404(client) -> None:
    assert client.get("/events/999").status_code == 404


def test_data_persists_across_app_instances(tmp_path) -> None:
    db = tmp_path / "persist.db"
    settings = Settings()
    app1 = create_app(db, settings=settings, analyzer=ThreatAnalyzer())
    with TestClient(app1) as c1:
        c1.post("/events", json={"events": [_ev("ghp_persist")]})
    app1.state.store.close()

    app2 = create_app(db, settings=settings, analyzer=ThreatAnalyzer())
    with TestClient(app2) as c2:
        assert c2.get("/health").json()["events_stored"] == 1
        assert c2.get("/alerts/top").json()["alerts"][0]["threat_type"] == "GitHub_Token_Leak"
    app2.state.store.close()
