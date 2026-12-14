"""Priority scoring (P1-P4) from CVSS, EPSS, CISA KEV, and asset context.

Score (higher = fix sooner), all inputs are local data:

    score = CVSS_POINTS * cvss / 10
          + EPSS_POINTS * epss * epss_multiplier
          + KEV_POINTS          (if the CVE is in CISA KEV)
          + CRITICALITY_POINTS[asset criticality]
          + INTERNET_FACING_POINTS (if the asset is internet-facing)

    epss_multiplier = EPSS_HEAVY_MULTIPLIER  when kev is False AND the asset is
                                             internet-facing AND epss is known
                    = 1.0                    otherwise

The reported score is capped at MAX_SCORE (100). The raw formula can reach 135, so
capped scores can tie; ties and priority never use the unrounded value (see below).

Report order (see `sort_key`): priority (P1 first), then KEV before non-KEV within
the same priority, then higher score, then CVE id, then asset id. So a high-EPSS
internet-facing non-KEV finding that lands in P1 sits above a low-EPSS KEV finding
in P2. Within the same priority, KEV findings come first.

Priority is computed from the same rounded, capped score that is reported
(round(score, 2)), so a reported 75.0 is always P1.

The heavy multiplier exists because KEV only lists vulnerabilities with
confirmed exploitation. An internet-reachable host with a very high EPSS score
and no KEV entry is still likely to be hit soon, so it should out-rank a KEV
entry with negligible EPSS on a low-criticality internal host.
"""

from __future__ import annotations

from dataclasses import dataclass

# --- Named, documented constants --------------------------------------------

CVSS_POINTS = 40.0
"""Max points from CVSS base score (cvss 10.0 -> 40)."""

EPSS_POINTS = 30.0
"""Max points from EPSS at the normal 1.0x multiplier (epss 1.0 -> 30)."""

EPSS_HEAVY_MULTIPLIER = 2.5
"""EPSS multiplier for non-KEV findings on internet-facing assets (epss 1.0 -> 75)."""

KEV_POINTS = 30.0
"""Flat bonus when the CVE is in CISA KEV (known exploited in the wild)."""

INTERNET_FACING_POINTS = 5.0
"""Flat bonus for internet-facing assets (applies with or without KEV)."""

CRITICALITY_POINTS = {"low": 0.0, "medium": 5.0, "high": 10.0, "critical": 15.0}
"""Points by asset criticality from the asset list."""

P1_THRESHOLD = 75.0
P2_THRESHOLD = 55.0
P3_THRESHOLD = 35.0
"""score >= P1 -> P1, >= P2 -> P2, >= P3 -> P3, else P4."""

MAX_SCORE = 100.0
"""Upper bound of the reported score (the raw formula can exceed it, up to 135)."""

KEV_MIN_PRIORITY = "P2"
"""A KEV entry is never ranked below this priority, whatever the score."""

DUE_DAYS = {"P1": 3, "P2": 14, "P3": 30, "P4": 90}
"""Remediation SLA in days by priority."""


_RANK = {"P1": 1, "P2": 2, "P3": 3, "P4": 4}


@dataclass(frozen=True)
class Score:
    score: float
    priority: str
    epss_weight_applied: bool


def epss_weight_applies(kev: bool, internet_facing: bool, epss: float | None) -> bool:
    return (not kev) and internet_facing and epss is not None


def priority_for(score: float, kev: bool) -> str:
    if score >= P1_THRESHOLD:
        label = "P1"
    elif score >= P2_THRESHOLD:
        label = "P2"
    elif score >= P3_THRESHOLD:
        label = "P3"
    else:
        label = "P4"
    if kev and _RANK[label] > _RANK[KEV_MIN_PRIORITY]:
        label = KEV_MIN_PRIORITY
    return label


def score_finding(
    cvss: float | None,
    epss: float | None,
    kev: bool,
    criticality: str,
    internet_facing: bool,
) -> Score:
    weighted = epss_weight_applies(kev, internet_facing, epss)
    multiplier = EPSS_HEAVY_MULTIPLIER if weighted else 1.0
    total = CVSS_POINTS * (cvss or 0.0) / 10.0
    total += EPSS_POINTS * (epss or 0.0) * multiplier
    total += KEV_POINTS if kev else 0.0
    total += CRITICALITY_POINTS[criticality]
    total += INTERNET_FACING_POINTS if internet_facing else 0.0
    reported = min(round(total, 2), MAX_SCORE)
    return Score(reported, priority_for(reported, kev), weighted)


def sort_key(
    priority: str, kev: bool, score: float, cve: str, asset: str = ""
) -> tuple[int, int, float, str, str]:
    """Report order: priority (P1 first), then KEV before non-KEV, then higher
    score, then CVE id, then asset id."""
    return (_RANK[priority], 0 if kev else 1, -score, cve, asset)
