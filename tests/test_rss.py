"""The advisory feed adapter: RSS 2.0 and Atom."""

from datetime import UTC, datetime

import pytest
from conftest import by_label

from threat_signal_console import config, ingest, pipeline
from threat_signal_console.models import Source

NOW = datetime(2026, 11, 14, tzinfo=UTC)
WHEN = "Tue, 10 Nov 2026 09:00:00 +0000"


def source(location="memory", source_id="cert", **extra):
    return Source(id=source_id, name=source_id.upper(), kind="rss", tier=2, location=str(location), **extra)


def item(title, description="", when=WHEN, link="https://cert.example/1"):
    return f"<item><title>{title}</title><link>{link}</link><description><![CDATA[{description}]]></description><guid>{link}</guid><pubDate>{when}</pubDate></item>"


def feed(*items):
    return (
        "<?xml version='1.0' encoding='UTF-8'?><rss version='2.0'><channel><title>x</title>" + "".join(items) + "</channel></rss>"
    ).encode()


def read(*items, **extra):
    return ingest.normalize(source(**extra), feed(*items), NOW)


def test_rss_item_becomes_an_observation():
    result = read(item("Flaw in Example", "<p>Exploited: <b>CVE-2026-1234</b> &amp; more</p><script>CVE-2026-9999</script>"))
    (observation,) = result.observations
    assert observation.subject_key == "cve:CVE-2026-1234" and observation.observed_at == "2026-11-10T09:00:00Z"
    assert observation.title == "Flaw in Example" and observation.description == "Exploited: CVE-2026-1234 & more"
    assert observation.reference_url == "https://cert.example/1"


def test_atom_entry_is_read():
    body = b"""<feed xmlns="http://www.w3.org/2005/Atom"><entry><id>tag:1</id><title>CVE-2026-1234 alert</title>
      <link rel="self" href="https://a.example/self"/><link rel="alternate" href="https://a.example/1"/>
      <updated>2026-11-10T09:00:00Z</updated><summary/><content type="html">&lt;p&gt;Text&lt;/p&gt;</content></entry></feed>"""
    (observation,) = ingest.normalize(source(), body, NOW).observations
    assert observation.reference_url == "https://a.example/1" and observation.description == "Text"
    assert observation.attributes["feed_item"] == "tag:1"


@pytest.mark.parametrize("when", ["2026-11-10 09:00:00.0", "2026-11-10T09:00:00Z", "Tue, 10 Nov 2026 10:00:00 +0100"])
def test_date_formats_seen_in_real_feeds(when):
    assert read(item("CVE-2026-1234", when=when)).observations[0].observed_at == "2026-11-10T09:00:00Z"


def test_item_naming_several_cves_reports_each():
    result = read(item("Two flaws", "CVE-2026-1234 and CVE-2026-1235"))
    assert {observation.object_key for observation in result.observations} == {"CVE-2026-1234", "CVE-2026-1235"}
    assert result.observations[0].cve_ids == ["CVE-2026-1234"] and result.observations[0].attributes["also_names"] == "CVE-2026-1235"


def test_roundups_and_items_without_a_cve_are_left_out():
    def names(count):
        return " ".join(f"CVE-2026-{2000 + number}" for number in range(count))

    assert len(read(item("At the limit", names(25))).observations) == 25
    result = read(item("Monthly patches", names(26)), item("General advice"))
    assert result.observations == [] and result.left_out == {"names more than 25 CVEs": 1, "names no CVE": 1}


@pytest.mark.parametrize("phrase", ["Known Exploited Vulnerabilities (KEV) Catalog", "the KEV database", "known-exploited vulnerability"])
def test_items_that_cite_kev_cannot_corroborate_it(phrase):
    result = read(item("Update 1", f"CISA added CVE-2026-1234 to {phrase}."))
    assert result.observations == [] and result.left_out == {"cites the KEV catalog": 1}


def test_old_undated_and_untitled_items():
    old = item("CVE-2026-1234", when="Thu, 01 Oct 2026 00:00:00 +0000")
    result = read(old, item("CVE-2026-1235", when="soon"), item(""), max_age_days=30)
    assert result.observations == [] and result.skipped_old == 1 and len(result.rejected) == 2


@pytest.mark.parametrize(
    "body",
    [
        b"not xml",
        b"<html><body>Error</body></html>",
        b'<!DOCTYPE x [<!ENTITY a "aaaa">]><rss><channel/></rss>',
        feed(item("CVE-2026-1234")).decode().replace("UTF-8", "UTF-16").encode("utf-16"),
    ],
)
def test_bad_or_unsafe_xml_is_refused(body):
    with pytest.raises(ingest.IngestError):
        ingest.normalize(source(), body, NOW)


def test_one_feed_repeating_itself_is_not_a_spike(store, tmp_path):
    path = tmp_path / "feed.xml"
    repeats = [item(f"CVE-2026-1234 notice {hour}", when=f"Tue, 10 Nov 2026 0{hour}:00:00 +0000") for hour in (9, 7, 8)]
    path.write_bytes(feed(*repeats))
    pipeline.ingest_source(store, source(path))
    signal = by_label(store)["CVE-2026-1234"]
    assert signal["observation_count"] == 1 and signal["state"] == "WATCHED" and signal["last_seen"] == "2026-11-10T07:00:00Z"
    path.write_bytes(feed(*repeats[:1]))  # the earlier items scroll off the feed
    assert pipeline.ingest_source(store, source(path))["revised"] == 1
    assert by_label(store)["CVE-2026-1234"]["last_seen"] == "2026-11-10T07:00:00Z"  # still one report, same date


def test_two_independent_feeds_within_a_day_escalate(store, tmp_path):
    for name, hour in (("cert", "09"), ("vendor", "15")):
        path = tmp_path / f"{name}.xml"
        path.write_bytes(feed(item("CVE-2026-1234 exploited", when=f"Tue, 10 Nov 2026 {hour}:00:00 +0000")))
        run = pipeline.ingest_source(store, source(path, name))
        assert run["new"] == 1 and run["left_out"] == {}
    signal = by_label(store)["CVE-2026-1234"]
    assert signal["state"] == "ESCALATED" and signal["reason"] == "PASSED_ALL_GATES" and signal["source_count"] == 2


def test_shipped_sources_file_loads():
    sources = {entry.id: entry for entry in config.load_sources("config/sources.toml")}
    assert sources["cert-fr-alerts"].kind == sources["cisco-psirt"].kind == "rss"
    assert set(config.KINDS) == set(ingest.ADAPTERS)
