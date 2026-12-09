"""Minimal FastAPI service over the existing analyzer pipeline + SQLite.

Added 2026-12-09 with AI assistance (Claude Code). It does not replace the
Lambda-style handler or the stdlib dev/web servers; it wraps the same
``process_threat_input`` pipeline and adds persistence, dedupe and top-k.

Run locally (after ``pip install -e .[api]``)::

    CYBERSENTINEL_DB=cybersentinel.db uvicorn cybersentinel.api:app --reload

Endpoints:
    GET  /health
    POST /events            ingest a batch of events (deduplicated)
    GET  /events/{id}       one stored event with its verdict
    GET  /alerts/top?k=5    k most urgent threat alerts (heap top-k)
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, Field

from cybersentinel.analyzer import ThreatAnalyzer
from cybersentinel.config import Settings
from cybersentinel.models import ThreatInput
from cybersentinel.notifier import AlertNotifier
from cybersentinel.pipeline import build_analyzer, build_notifier, process_threat_input
from cybersentinel.ranking import dedupe_events, top_k_alerts
from cybersentinel.store import EventStore

MAX_BATCH = 500
MAX_TEXT = 100_000


class EventIn(BaseModel):
    source: str = Field(min_length=1, max_length=64)
    query: str = Field(min_length=1, max_length=512)
    raw_text: str = Field(default="", max_length=MAX_TEXT)


class IngestRequest(BaseModel):
    events: list[EventIn] = Field(min_length=1, max_length=MAX_BATCH)


def _public_alert(event: dict[str, Any]) -> dict[str, Any]:
    """Alert view without the raw leaked text (avoid re-exposing secrets)."""
    keys = ("id", "source", "query", "severity", "threat_type", "summary",
            "seen_count", "created_at", "last_seen_at")
    return {key: event[key] for key in keys}


def create_app(
    db_path: str | Path,
    settings: Settings | None = None,
    analyzer: ThreatAnalyzer | None = None,
    notifier_factory: Any | None = None,
) -> FastAPI:
    """Build an app bound to one SQLite file. Tests pass a temp path."""
    settings = settings or Settings.from_env()
    analyzer = analyzer or build_analyzer(settings)
    make_notifier = notifier_factory or (lambda: build_notifier(settings))
    store = EventStore(db_path)

    app = FastAPI(title="CyberSentinel API", version="0.2.0")
    app.state.store = store

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {"ok": True, "events_stored": store.count()}

    @app.post("/events")
    def ingest(request: IngestRequest) -> dict[str, Any]:
        unique = dedupe_events(event.model_dump() for event in request.events)
        results: list[dict[str, Any]] = []
        inserted = 0
        for event in unique:
            existing = store.get_by_fingerprint(event["fingerprint"])
            if existing is not None:
                stored = store.bump_seen(event["fingerprint"], event["duplicate_count"])
                status = "duplicate"
            else:
                notifier: AlertNotifier = make_notifier()
                outcome = process_threat_input(
                    ThreatInput(event["source"], event["query"], event["raw_text"]),
                    settings=settings,
                    analyzer=analyzer,
                    notifier=notifier,
                )
                stored = store.insert(
                    fingerprint=event["fingerprint"],
                    source=event["source"],
                    query=event["query"],
                    raw_text=event["raw_text"],
                    verdict=outcome["verdict"],
                    seen_count=event["duplicate_count"],
                )
                status = "inserted"
                inserted += 1
            results.append(
                {
                    "id": stored["id"],
                    "fingerprint": stored["fingerprint"],
                    "status": status,
                    "seen_count": stored["seen_count"],
                    "verdict": {
                        "is_threat": stored["is_threat"],
                        "threat_type": stored["threat_type"],
                        "severity": stored["severity"],
                        "summary": stored["summary"],
                    },
                }
            )
        return {
            "received": len(request.events),
            "unique_in_batch": len(unique),
            "inserted": inserted,
            "duplicates": len(request.events) - inserted,
            "results": results,
        }

    @app.get("/events/{event_id}")
    def get_event(event_id: int) -> dict[str, Any]:
        event = store.get(event_id)
        if event is None:
            raise HTTPException(status_code=404, detail="event not found")
        return event

    @app.get("/alerts/top")
    def top_alerts(k: int = Query(default=5, ge=1, le=100)) -> dict[str, Any]:
        alerts = top_k_alerts(store.threat_alerts(), k)
        return {"k": k, "alerts": [_public_alert(alert) for alert in alerts]}

    return app


def _default_app() -> FastAPI:
    return create_app(os.getenv("CYBERSENTINEL_DB", "cybersentinel.db"))


def __getattr__(name: str) -> Any:
    # Lazy ``app`` so importing this module (e.g. in tests) does not create a
    # database file in the working directory.
    if name == "app":
        return _default_app()
    raise AttributeError(name)
