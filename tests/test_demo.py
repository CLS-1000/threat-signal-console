"""The headless demo runs end to end on the synthetic feeds."""

import runpy
from pathlib import Path


def test_demo_runs(capsys):
    demo = runpy.run_path(str(Path(__file__).parent.parent / "examples" / "demo.py"))
    assert demo["main"]() == 0
    out = capsys.readouterr().out
    assert "PASSED_ALL_GATES" in out
    assert "hash chain ok: True" in out
