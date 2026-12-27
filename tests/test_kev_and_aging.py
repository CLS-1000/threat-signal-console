"""The KEV listing rule, the age of escalations, and the scoring version stamp."""

import json
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from threat_signal_console import calibration, cli, gates, pipeline
from threat_signal_console.gates import Thresholds
from threat_signal_console.models import Source
from threat_signal_console.store import Store
from threat_signal_console.web.app import create_app

SCORES = {"volume": 1.0, "velocity": 0.333, "credibility": 0.9, "novelty": 1.0}
NOVEL = {"most_similar_signal": None, "max_similarity": 0.0, "new_indicator_count": 1}


def listing(days, ransomware=False):
    return {"listed_at": "2026-11-10T00:00:00Z", "days_listed_when_first_seen": days, "ransomware": ransomware}


def entry(cve, days_ago, ransomware="Unknown"):
    return {
        "cveID": cve,
        "vulnerabilityName": f"Example flaw {cve}",
        "dateAdded": (datetime.now(UTC) - timedelta(days=days_ago)).strftime("%Y-%m-%d"),
        "shortDescription": f"Text about {cve}.",
        "knownRansomwareCampaignUse": ransomware,
    }


@pytest.fixture
def ingest_kev(store, tmp_path):
    def run(*entries):
        feed = tmp_path / "kev.json"
        feed.write_text(json.dumps({"vulnerabilities": list(entries)}))
        result = pipeline.ingest_source(store, Source(id="kev", name="KEV", kind="kev", tier=1, location=str(feed)))
        assert "error" not in result
        return result

    return run


def current(store, now=None):
    return {signal["label"]: signal for signal in pipeline.list_signals(store, now=now)["signals"]}


@pytest.mark.parametrize(
    "kev, state, reason",
    [
        (None, "WATCHED", "VELOCITY_BELOW_THRESHOLD"),
        (listing(7), "ESCALATED", "KEV_RECENT"),
        (listing(8), "WATCHED", "VELOCITY_BELOW_THRESHOLD"),
        (listing(400, ransomware=True), "ESCALATED", "KEV_RANSOMWARE"),
    ],
)
def test_kev_rule_boundaries(kev, state, reason):
    decision = gates.decide(SCORES, NOVEL, Thresholds(), kev)
    assert (decision["state"], decision["reason"]) == (state, reason)


def test_kev_rule_only_replaces_velocity():
    kev = listing(0, ransomware=True)
    redundant = {"most_similar_signal": "x", "max_similarity": 0.9, "new_indicator_count": 0, "most_similar_title": "X"}
    assert gates.decide({**SCORES, "volume": 0.4}, NOVEL, Thresholds(), kev)["reason"] == "VOLUME_BELOW_FLOOR"
    assert gates.decide({**SCORES, "credibility": 0.3}, NOVEL, Thresholds(), kev)["reason"] == "PROVENANCE_BELOW_FLOOR"
    assert gates.decide({**SCORES, "credibility": 0.5}, NOVEL, Thresholds(), kev)["state"] == "DROPPED"
    assert gates.decide(SCORES, redundant, Thresholds(), kev)["reason"] == "REDUNDANT"
    assert gates.decide({**SCORES, "velocity": 1.0}, NOVEL, Thresholds(), kev)["reason"] == "PASSED_ALL_GATES"


def test_kev_feed_end_to_end(store, ingest_kev):
    ingest_kev(entry("CVE-2026-1001", 2), entry("CVE-2026-1002", 20), entry("CVE-2026-1003", 20, "Known"))
    signals = current(store)
    assert signals["CVE-2026-1001"]["reason"] == "KEV_RECENT"
    assert signals["CVE-2026-1002"]["state"] == "WATCHED"
    assert signals["CVE-2026-1003"]["reason"] == "KEV_RANSOMWARE" and not signals["CVE-2026-1003"]["aged"]


def test_listing_later_tied_to_ransomware_escalates(store, ingest_kev):
    ingest_kev(entry("CVE-2026-1002", 20))
    assert ingest_kev(entry("CVE-2026-1002", 20, "Known"))["revised"] == 1
    assert current(store)["CVE-2026-1002"]["reason"] == "KEV_RANSOMWARE"


def test_a_stix_feed_cannot_claim_a_kev_listing(store, tmp_path):
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    fake = {
        "type": "vulnerability",
        "id": "vulnerability--00000000-0000-4000-8000-000000000001",
        "created": now,
        "name": "CVE-2026-1001",
        "kev_listing": True,
        "known_ransomware_use": "Known",
        "attributes": {"kev_listing": True},
        **{key: value for key, value in entry("CVE-2026-1001", 0, "Known").items()},
    }
    feed = tmp_path / "fake.json"
    feed.write_text(json.dumps([fake]))
    pipeline.ingest_source(store, Source(id="v", name="V", kind="stix", tier=2, location=str(feed)))
    signal = current(store)["CVE-2026-1001"]
    assert signal["detail"]["kev"] is None and signal["state"] == "WATCHED"


def test_recent_window_is_adjustable_and_validated(store, ingest_kev):
    ingest_kev(entry("CVE-2026-1001", 2), entry("CVE-2026-1002", 20))
    assert pipeline.set_thresholds(store, {"kev_recent_days": 1}, "tester")["signals_changed"] == 1
    assert current(store)["CVE-2026-1001"]["state"] == "WATCHED"
    pipeline.set_thresholds(store, {"kev_recent_days": 21}, "tester")
    assert current(store)["CVE-2026-1002"]["state"] == "ESCALATED"
    with pytest.raises(ValueError):
        Thresholds.from_dict({"kev_recent_days": 366})
    client = TestClient(create_app(store.dir))
    assert client.put("/api/v1/thresholds", json={"set_by": "t", "kev_recent_days": 5}).status_code == 200
    assert client.put("/api/v1/thresholds", json={"set_by": "t", "kev_recent_days": 999}).status_code == 422


def test_recent_kev_escalation_ages_out_without_touching_the_log(store, ingest_kev):
    ingest_kev(entry("CVE-2026-1001", 0), entry("CVE-2026-1002", 0, "Known"))
    events, today = store.status()["audit_events"], datetime.now(UTC)
    assert not current(store, today + timedelta(days=7))["CVE-2026-1001"]["aged"]
    later = pipeline.list_signals(store, now=today + timedelta(days=8))
    assert later["counts"] == {"ESCALATED": 1, "WATCHED": 0, "DROPPED": 0, "AGED": 1}
    signal = current(store, today + timedelta(days=8))["CVE-2026-1001"]
    assert signal["aged"] and signal["age_days"] == 8 and signal["state"] == "ESCALATED"
    assert store.status()["audit_events"] == events and store.verify()["ok"]


def test_other_escalations_age_after_the_general_window():
    evaluation = {"state": "ESCALATED", "reason": "PASSED_ALL_GATES", "as_of": "2026-11-10T23:00:00Z"}
    at = datetime(2026, 11, 10, 1, tzinfo=UTC)
    assert not gates.escalation_age(evaluation, Thresholds(), at + timedelta(days=gates.ESCALATION_CURRENT_DAYS))["aged"]
    assert gates.escalation_age(evaluation, Thresholds(), at + timedelta(days=gates.ESCALATION_CURRENT_DAYS + 1))["aged"]
    watched = {**evaluation, "state": "WATCHED"}
    assert not gates.escalation_age(watched, Thresholds(), at + timedelta(days=900))["aged"]


def test_scoring_version_is_stamped(store, ingest_kev):
    ingest_kev(entry("CVE-2026-1001", 0))
    signal = current(store)["CVE-2026-1001"]
    assert signal["scoring_version"] == gates.SCORING_VERSION
    verdict = pipeline.record_verdict(store, signal["signal_id"], "tester", "THREAT")
    assert verdict["snapshot"]["scoring_version"] == gates.SCORING_VERSION and verdict["snapshot"]["kev"]
    assert store.get_signal(signal["signal_id"])["evaluation_history"][0]["scoring_version"] == gates.SCORING_VERSION
    assert calibration.report(store)["at_saved_thresholds"]["true_positive"] == 1  # the replay knows the KEV rule


def test_log_written_before_versions_is_upgraded_on_ingest(store, ingest_kev, tmp_path):
    """Rewrite a log the way 0.1.0 wrote it: no version, no kev detail, no marker, no recent-days setting."""
    kev = entry("CVE-2026-1001", 1)
    ingest_kev(kev)
    signal = current(store)["CVE-2026-1001"]
    pipeline.record_verdict(store, signal["signal_id"], "tester", "THREAT")
    old = Store(tmp_path / "old")
    for line in store.log_path.read_text().splitlines():
        event = json.loads(line)
        kind, payload = event["event_type"], event["payload"]
        if kind == "OBSERVATION":
            del payload["attributes"]["kev_listing"]
        if kind == "EVALUATION":
            del payload["scoring_version"], payload["detail"]["kev"], payload["thresholds"]["kev_recent_days"]
            payload.update(state="WATCHED", reason="VELOCITY_BELOW_THRESHOLD")
        if kind == "VERDICT":
            del payload["snapshot"]["scoring_version"], payload["snapshot"]["kev"]
        old.write([(kind, payload)])

    before = current(old)["CVE-2026-1001"]
    assert before["state"] == "WATCHED" and before["scoring_version"] == 1
    report = calibration.report(old)
    assert report["judged_signals"] == 0 and report["verdicts_under_other_versions"] == 1 and "left out" in report["note"]

    source = Source(id="kev", name="KEV", kind="kev", tier=1, location=str(tmp_path / "kev.json"))
    run = pipeline.ingest_source(old, source)
    assert run["unchanged"] == 1 and run["signals_rescored"] == 1
    assert current(old)["CVE-2026-1001"]["reason"] == "KEV_RECENT"
    assert pipeline.ingest_source(old, source)["signals_rescored"] == 0
    assert old.verify()["ok"]


def test_cli_reports_and_sets_the_window(tmp_path, capsys):
    feed = tmp_path / "kev.json"
    feed.write_text(json.dumps({"vulnerabilities": [entry("CVE-2026-1001", 0)]}))
    base = ["--data-dir", str(tmp_path / "d")]
    assert cli.main([*base, "ingest", "--file", str(feed), "--kind", "kev", "--tier", "1", "--name", "KEV"]) == 0
    assert "Signals now: 1 escalated" in capsys.readouterr().out
    assert cli.main([*base, "thresholds", "--kev-recent-days", "3"]) == 0
    assert '"kev_recent_days": 3.0' in capsys.readouterr().out
    with pytest.raises(SystemExit):
        cli.main([*base, "serve", "--as-of", "soon"])
