# Added 2026-12-09 with AI assistance (Claude Code).
import random

from cybersentinel.ranking import alert_score, dedupe_events, fingerprint, top_k_alerts


def _alert(i: int, severity: str, seen: int = 1, created: str = "2026-12-09T00:00:00+00:00") -> dict:
    return {"id": i, "severity": severity, "seen_count": seen, "created_at": created}


def test_fingerprint_ignores_whitespace_and_source_case_but_not_secret_case() -> None:
    a = fingerprint("GitHub", " acme ", "AWS_SECRET_ACCESS_KEY=abc\n")
    b = fingerprint("github", "acme", "AWS_SECRET_ACCESS_KEY=abc")
    c = fingerprint("github", "acme", "aws_secret_access_key=abc")
    assert a == b
    assert a != c


def test_dedupe_empty_input() -> None:
    assert dedupe_events([]) == []


def test_dedupe_keeps_first_and_counts_duplicates() -> None:
    events = [
        {"source": "github", "query": "q", "raw_text": "ghp_1", "tag": "first"},
        {"source": "github", "query": "q", "raw_text": "other"},
        {"source": "GITHUB", "query": "q ", "raw_text": "ghp_1  ", "tag": "second"},
    ]
    result = dedupe_events(events)
    assert [e["raw_text"] for e in result] == ["ghp_1", "other"]
    assert result[0]["tag"] == "first"
    assert result[0]["duplicate_count"] == 2
    assert result[1]["duplicate_count"] == 1
    assert "fingerprint" not in events[0]  # input not mutated


def test_dedupe_tolerates_missing_fields() -> None:
    result = dedupe_events([{}, {"source": None, "query": None, "raw_text": None}])
    # Missing keys and None values both normalize to "" -> one event.
    assert len(result) == 1
    assert result[0]["duplicate_count"] == 2


def test_top_k_zero_negative_and_empty() -> None:
    alerts = [_alert(1, "HIGH")]
    assert top_k_alerts(alerts, 0) == []
    assert top_k_alerts(alerts, -3) == []
    assert top_k_alerts([], 5) == []


def test_top_k_larger_than_n_returns_all_sorted() -> None:
    alerts = [_alert(1, "LOW"), _alert(2, "CRITICAL"), _alert(3, "MEDIUM")]
    assert [a["id"] for a in top_k_alerts(alerts, 10)] == [2, 3, 1]


def test_top_k_orders_by_severity_then_seen_then_recency() -> None:
    alerts = [
        _alert(1, "HIGH", seen=1, created="2026-12-01T00:00:00+00:00"),
        _alert(2, "HIGH", seen=5, created="2026-12-01T00:00:00+00:00"),
        _alert(3, "HIGH", seen=5, created="2026-12-08T00:00:00+00:00"),
        _alert(4, "CRITICAL", seen=1),
        _alert(5, "LOW", seen=99),
    ]
    assert [a["id"] for a in top_k_alerts(alerts, 3)] == [4, 3, 2]


def test_top_k_ties_prefer_earlier_input() -> None:
    alerts = [_alert(i, "HIGH") for i in range(6)]
    assert [a["id"] for a in top_k_alerts(alerts, 3)] == [0, 1, 2]


def test_top_k_unknown_severity_ranks_last_and_bad_seen_count_is_safe() -> None:
    alerts = [
        {"id": 1, "severity": "bogus", "seen_count": 1000},
        {"id": 2, "severity": "low", "seen_count": "not-a-number"},
    ]
    assert [a["id"] for a in top_k_alerts(alerts, 1)] == [2]


def test_top_k_accepts_a_generator_stream() -> None:
    stream = (_alert(i, "MEDIUM", seen=i) for i in range(1000))
    assert [a["id"] for a in top_k_alerts(stream, 2)] == [999, 998]


def test_top_k_matches_full_sort_on_random_data() -> None:
    rng = random.Random(2110)
    severities = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    alerts = [_alert(i, rng.choice(severities), seen=rng.randint(1, 4)) for i in range(300)]
    for k in (1, 7, 50, 300):
        expected = sorted(
            alerts, key=lambda a: (alert_score(a), -a["id"]), reverse=True
        )[:k]
        assert top_k_alerts(alerts, k) == expected
