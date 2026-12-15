"""Passive vulnerability triage: normalize, dedupe, and prioritize findings.

Everything here works on data you hand it (scan exports, an asset list, and
optional EPSS/KEV enrichment). It never opens a network connection and never
runs or generates exploit code.
"""

from ownscan.triage.models import AssetInfo, RawFinding
from ownscan.triage.pipeline import build_report

__all__ = ["AssetInfo", "RawFinding", "build_report"]
