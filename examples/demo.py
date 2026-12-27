"""Headless demo on the synthetic feeds: ingest, triage, a verdict, and a chain check.

Everything in the example feeds is made up. The demo writes to a throwaway
folder and leaves ./data alone.

    python examples/demo.py            # or: make demo-report
"""

from __future__ import annotations

import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from threat_signal_console import calibration, config, pipeline
from threat_signal_console.store import Store

SOURCES = Path(__file__).parent / "sources.toml"
AS_OF = datetime(2026, 11, 11, tzinfo=UTC)  # the example feeds are dated; judge their age from then


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="tsc-demo-") as folder:
        store = Store(Path(folder))

        print("[Ingest]")
        for source in config.load_sources(SOURCES):
            run = pipeline.ingest_source(store, source)
            print(f"  {source.id} (tier {source.tier}): {run['new']} new, {run['signals_evaluated']} signal(s) evaluated")

        print("\n[Triage]")
        signals = pipeline.list_signals(store, now=AS_OF)["signals"]
        print(f"  {'state':<10} {'reason':<28} {'vol':>5} {'vel':>5} {'cred':>5} {'nov':>5}  subject")
        for signal in sorted(signals, key=lambda item: (item["state"], item["label"])):
            scores = signal["scores"]
            print(
                f"  {signal['state']:<10} {signal['reason']:<28} {scores['volume']:>5.2f} {scores['velocity']:>5.2f} "
                f"{scores['credibility']:>5.2f} {scores['novelty']:>5.2f}  {signal['label']}"
            )

        print("\n[Verdict]")
        first = signals[0]
        verdict = pipeline.record_verdict(store, first["signal_id"], "demo-analyst", "NOISE", "Demo verdict on synthetic data.")
        print(f"  demo-analyst called {first['label']} NOISE: recorded as {verdict.get('outcome', 'recorded')}")
        print(f"  {calibration.report(store)['note']}")

        print("\n[Audit Log]")
        result = store.verify()
        print(f"  hash chain ok: {result['ok']}, problems: {len(result['problems'])}, head: {result['head_hash'][:16]}…")
        return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
