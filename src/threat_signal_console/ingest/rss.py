"""Advisory feeds in RSS 2.0 or Atom, such as a CERT's alerts or a vendor's security advisories.

One feed is one voice. However many items a feed publishes about a CVE, they become a
single observation dated by the earliest, so a publisher cannot create a spike by
repeating itself.

Items that cite CISA's KEV catalog are left out. They usually exist because CISA added
the CVE, so counting them would let the KEV listing corroborate itself.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from typing import Any

from threat_signal_console.models import CVE_RE, Observation, Source, parse_time, to_iso

MAX_CVES_PER_ITEM = 25  # above this an item is a roundup (a monthly patch list), not a report about any one CVE
CITES_KEV_RE = re.compile(r"known[\s-]+exploited[\s-]+vulnerabilit|\bKEV\b", re.IGNORECASE)
TEXT_FIELDS = ("title", "description", "summary", "content", "encoded")
DATE_FIELDS = ("pubDate", "published", "date", "updated")  # first one present wins


def parse(body: bytes) -> ET.Element:
    """Parse feed XML. Document types are refused: feeds do not need them, and they allow entity attacks."""
    if b"\x00" in body or b"<!doctype" in body.lower() or b"<!entity" in body.lower():
        raise ValueError("feed declares a document type or is not UTF-8")
    return ET.fromstring(body)


def normalize(source: Source, document: Any, now: datetime | None = None):
    from threat_signal_console.ingest import IngestError, NormalizeResult

    if not isinstance(document, ET.Element) or _local(document) not in ("rss", "feed", "RDF"):
        raise IngestError(f"{source.id}: expected an RSS or Atom feed")

    result = NormalizeResult()
    cutoff = None
    if source.max_age_days is not None:
        cutoff = (now or datetime.now(UTC)) - timedelta(days=source.max_age_days)

    earliest: dict[str, tuple[datetime, dict[str, Any], list[str]]] = {}
    for position, element in enumerate(item for item in document.iter() if _local(item) in ("item", "entry")):
        item = _read_item(element)
        if not item["title"]:
            result.rejected.append(f"item {position}: no title")
            continue
        observed = _parse_date(item["published"])
        if observed is None:
            result.rejected.append(f"item {position}: missing or malformed date {item['published']!r}")
            continue
        if cutoff is not None and observed < cutoff:
            result.skipped_old += 1
            continue
        text = f"{item['title']}\n{item['description']}"
        cve_ids = sorted({match.group(0).upper() for match in CVE_RE.finditer(text)})
        reason = None
        if not cve_ids:
            reason = "names no CVE"
        elif len(cve_ids) > MAX_CVES_PER_ITEM:
            reason = f"names more than {MAX_CVES_PER_ITEM} CVEs"
        elif CITES_KEV_RE.search(text):
            reason = "cites the KEV catalog"
        if reason:
            result.left_out[reason] = result.left_out.get(reason, 0) + 1
            continue
        for cve_id in cve_ids:
            if cve_id not in earliest or observed < earliest[cve_id][0]:
                earliest[cve_id] = (observed, item, cve_ids)

    for cve_id, (observed, item, cve_ids) in earliest.items():
        others = [other for other in cve_ids if other != cve_id]
        result.observations.append(
            Observation(
                source_id=source.id,
                source_name=source.name,
                source_uri=source.location,
                source_tier=source.tier,
                object_key=cve_id,
                subject_key=f"cve:{cve_id}",
                title=item["title"],
                description=item["description"],
                observed_at=to_iso(observed),
                raw=item,
                cve_ids=[cve_id],
                indicators=[{"type": "cve", "value": cve_id}],
                reference_url=item["link"] if item["link"].startswith(("http://", "https://")) else None,
                attributes={"feed_item": item["id"], **({"also_names": ", ".join(others)} if others else {})},
            )
        )
    return result


def _local(element: ET.Element) -> str:
    return str(element.tag).rsplit("}", 1)[-1]


def _read_item(element: ET.Element) -> dict[str, str]:
    fields: dict[str, str] = {}
    link = ""
    for child in element:
        name, text = _local(child), "".join(child.itertext()).strip()
        if name == "link":
            if child.get("rel", "alternate") == "alternate":
                link = link or (child.get("href") or text).strip()
        elif text and name not in fields:
            fields[name] = text
    texts = [_plain(fields[name]) for name in TEXT_FIELDS[1:] if name in fields]
    return {
        "id": fields.get("guid") or fields.get("id") or link,
        "title": _plain(fields.get("title", "")),
        "link": link,
        "published": next((fields[name] for name in DATE_FIELDS if name in fields), ""),
        "description": max(texts, key=len, default=""),
    }


def _parse_date(value: str) -> datetime | None:
    for reader in (parsedate_to_datetime, parse_time):
        try:
            moment = reader(value)
        except (TypeError, ValueError):
            continue
        return moment if moment.tzinfo else moment.replace(tzinfo=UTC)
    return None


class _Text(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.hidden = 0

    def handle_starttag(self, tag: str, attrs: Any) -> None:
        self.hidden += tag in ("script", "style")
        self.parts.append(" ")

    def handle_endtag(self, tag: str) -> None:
        self.hidden = max(0, self.hidden - (tag in ("script", "style")))
        self.parts.append(" ")

    def handle_data(self, data: str) -> None:
        if not self.hidden:
            self.parts.append(data)


def _plain(markup: str) -> str:
    """Visible text of an HTML fragment, on one line."""
    reader = _Text()
    reader.feed(markup)
    reader.close()
    return " ".join("".join(reader.parts).split())
