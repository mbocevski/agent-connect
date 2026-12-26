"""The nightly's report job waits for every other job: a job it doesn't wait
for can fail after the report, which then closes the issue as if all passed."""

from __future__ import annotations

import re
from pathlib import Path

NIGHTLY = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "nightly.yml"


def test_the_report_waits_for_every_job() -> None:
    jobs = NIGHTLY.read_text(encoding="utf-8").split("\njobs:\n", 1)[1]
    names = set(re.findall(r"^  ([a-z][a-z0-9-]*):$", jobs, re.M))
    needs = jobs.split("\n  notify:\n", 1)[1].split("needs:\n", 1)[1].split("    runs-on:", 1)[0]
    assert set(re.findall(r"^      - (\S+)$", needs, re.M)) == names - {"notify"}
