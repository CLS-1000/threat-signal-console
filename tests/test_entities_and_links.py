"""Threat entities stay separate from the CVEs they mention, and relationships link them without scoring them."""

import json

import pytest
from fastapi.testclient import TestClient

from threat_signal_console import pipeline
from threat_signal_console.ingest import stix
from threat_signal_console.models import Source, signal_id_for
from threat_signal_console.store import Store
from threat_signal_console.web.app import create_app

WHEN = "2026-11-10T09:00:00Z"
CVE = "CVE-2098-0001"


def ref(kind, number):
    return f"{kind}--00000000-0000-4000-8000-{number:012d}"


def item(kind, number, name, description=""):
    return {"type": kind, "id": ref(kind, number), "created": WHEN, "name": name, "description": description}


def link(number, source_ref, kind, target_ref, **extra):
    return {
        "type": "relationship",
        "id": ref("relationship", number),
        "relationship_type": kind,
        "source_ref": source_ref,
        "target_ref": target_ref,
        **extra,
    }


GROUP = item("intrusion-set", 1, "Example Group", f"Has used {CVE}.")
MALWARE = item("malware", 2, "ExampleLoader", f"Dropped through {CVE}.")
CAMPAIGN = item("campaign", 3, "Example Campaign", f"Built around {CVE}.")
FLAW = item("vulnerability", 4, CVE)
USES = link(1, GROUP["id"], "uses", MALWARE["id"], description="Seen in one intrusion.")
EXPLOITS = link(2, MALWARE["id"], "exploits", FLAW["id"])


@pytest.fixture
def ingest(store, tmp_path):
    def run(*objects, source_id="vendor", into=store):
        feed = tmp_path / f"{source_id}.json"
        feed.write_text(json.dumps({"type": "bundle", "id": "bundle--x", "objects": list(objects)}))
        result = pipeline.ingest_source(into, Source(id=source_id, name=source_id.title(), kind="stix", tier=2, location=str(feed)))
        assert "error" not in result
        return result

    return run


def titles(store):
    return {signal["title"]: signal for signal in pipeline.list_signals(store)["signals"]}


def links(store, title):
    found = pipeline.signal_detail(store, titles(store)[title]["signal_id"])["links"]
    return {(item["direction"], item["type"], item["title"], item["basis"]) for item in found}


def test_entities_naming_one_cve_are_not_a_spike_on_it(store, ingest):
    ingest(GROUP, MALWARE, CAMPAIGN, FLAW)
    signals = titles(store)
    assert len(signals) == 4 and {signal["state"] for signal in signals.values()} == {"WATCHED"}
    assert signals[CVE]["observation_count"] == 1 and signals[CVE]["scores"]["velocity"] == pytest.approx(0.333)
    assert signals["Example Group"]["kind"] == "intrusion-set" and signals[CVE]["kind"] == "vulnerability"


@pytest.mark.parametrize("kind", sorted(stix.ENTITY_TYPES))
def test_entity_types_are_always_their_own_subject(kind):
    assert stix.subject_key_for(kind, f"{CVE} thing", [CVE], ref(kind, 1)) == f"stix:{ref(kind, 1)}"


@pytest.mark.parametrize("kind", sorted(stix.SIGNAL_TYPES - stix.ENTITY_TYPES))
def test_reporting_about_a_cve_still_joins_it(kind):
    assert stix.subject_key_for(kind, "Advisory", [CVE], ref(kind, 1)) == f"cve:{CVE}"


def test_relationships_link_signals_in_both_directions(store, ingest):
    assert ingest(GROUP, MALWARE, FLAW, USES, EXPLOITS)["links_stored"] == 2
    assert links(store, "ExampleLoader") == {
        ("incoming", "uses", "Example Group", "relationship"),
        ("outgoing", "exploits", CVE, "relationship"),  # and no second "names" link to the same CVE
    }
    assert links(store, CVE) == {
        ("incoming", "exploits", "ExampleLoader", "relationship"),
        ("incoming", "names", "Example Group", "named_cve"),
    }


def test_links_never_change_a_score_or_state(store, ingest, tmp_path):
    ingest(GROUP, MALWARE, FLAW)
    plain = {title: (signal["scores"], signal["state"]) for title, signal in titles(store).items()}
    other = Store(tmp_path / "other")
    ingest(GROUP, MALWARE, FLAW, USES, EXPLOITS, into=other)
    assert {title: (signal["scores"], signal["state"]) for title, signal in titles(other).items()} == plain


def test_link_waits_until_both_ends_are_stored(store, ingest):
    run = ingest(GROUP, USES)
    assert (run["links_stored"], run["links_waiting"]) == (0, 1)
    ingest(MALWARE, source_id="second")  # the other end arrives from another feed
    run = ingest(GROUP, USES)
    assert (run["links_stored"], run["links_waiting"]) == (1, 0)
    assert ingest(GROUP, USES)["links_stored"] == 0


def test_revoked_relationship_is_hidden(store, ingest):
    ingest(GROUP, MALWARE, USES)
    assert ("outgoing", "uses", "ExampleLoader", "relationship") in links(store, "Example Group")
    assert ingest(GROUP, MALWARE, {**USES, "revoked": True})["links_stored"] == 1
    assert links(store, "Example Group") == set()


def test_relationships_to_other_types_are_ignored_and_malformed_ones_rejected(store, ingest):
    run = ingest(
        GROUP,
        link(5, GROUP["id"], "attributed-to", ref("identity", 9)),
        link(6, GROUP["id"], "uses", "not-an-id"),
        {**link(7, GROUP["id"], "uses", MALWARE["id"]), "relationship_type": None},
    )
    assert run["rejected"] == 2 and run["links_stored"] == 0 and run["links_waiting"] == 0


def test_revision_that_names_another_cve_moves_the_observation(store, ingest):
    report = item("report", 8, f"{CVE} advisory")
    ingest(report)
    ingest({**report, "name": "CVE-2098-0002 advisory"})
    (signal,) = pipeline.list_signals(store)["signals"]
    assert signal["label"] == "CVE-2098-0002" and signal["state"] is not None
    assert store.get_signal(signal["signal_id"])["observations"][0]["revision"] == 2


def test_entities_merged_by_an_earlier_release_are_separated(store, ingest, tmp_path):
    """Rewrite a log with every entity filed under the CVE, then ingest a feed that no longer has them."""
    ingest(GROUP, MALWARE, CAMPAIGN, FLAW)
    old = Store(tmp_path / "old")
    merged = signal_id_for(f"cve:{CVE}")
    for line in store.log_path.read_text().splitlines():
        event = json.loads(line)
        if event["event_type"] == "OBSERVATION":
            old.write([("OBSERVATION", {**event["payload"], "subject_key": f"cve:{CVE}", "signal_id": merged})])
    pipeline.evaluate_signals(old, {merged}, "observation")
    (before,) = pipeline.list_signals(old)["signals"]
    assert before["state"] == "ESCALATED" and before["observation_count"] == 4
    pipeline.record_verdict(old, merged, "tester", "NOISE")

    ingest(FLAW, into=old)
    after = titles(old)
    assert set(after) == {CVE, "Example Group", "ExampleLoader", "Example Campaign"}
    assert {signal["state"] for signal in after.values()} == {"WATCHED"}
    assert after[CVE]["verdict_count"] == 1
    group = old.get_signal(after["Example Group"]["signal_id"])["observations"][0]
    assert group["revision"] == 1 and group["revised_at"] is None  # moved, not edited by its source
    events = old.status()["audit_events"]
    ingest(FLAW, into=old)
    assert old.status()["audit_events"] == events + 1  # only the ingest record: nothing left to move

    old.rebuild()
    assert {title: signal["state"] for title, signal in titles(old).items()} == {title: "WATCHED" for title in after}
    assert old.verify()["ok"] and not old.verify()["apply_errors"]


def test_a_signal_left_empty_leaves_the_list(store, ingest):
    ingest(GROUP)
    merged = signal_id_for(f"cve:{CVE}")
    (stored,) = store.get_signal(titles(store)["Example Group"]["signal_id"])["observations"]
    payload = {key: stored[key] for key in pipeline.OBSERVATION_FIELDS}
    store.write([("OBSERVATION", {**payload, "subject_key": f"cve:{CVE}", "signal_id": merged})])
    assert [signal["signal_id"] for signal in pipeline.list_signals(store)["signals"]] == [merged]
    ingest(GROUP)
    assert [signal["title"] for signal in pipeline.list_signals(store)["signals"]] == ["Example Group"]
    assert store.get_signal(merged) is None


def test_api_returns_links(store, ingest):
    ingest(GROUP, MALWARE, USES)
    body = TestClient(create_app(store.dir)).get(f"/api/v1/signals/{titles(store)['Example Group']['signal_id']}").json()
    (found,) = body["links"]
    assert found["title"] == "ExampleLoader" and found["kind"] == "malware" and found["description"] == "Seen in one intrusion."
