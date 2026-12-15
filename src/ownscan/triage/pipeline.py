"""Authorize, dedupe across sources, score, and build the report.vuln payload."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from ownscan.triage.models import AssetInfo, RawFinding, require_bool, validate_epss
from ownscan.triage.scoring import DUE_DAYS, Score, score_finding, sort_key

REPORT_FROM = "shield-vuln"
REPORT_TYPE = "report.vuln"


@dataclass(frozen=True)
class Enrichment:
    """EPSS probability (0-1, None if unknown) and CISA KEV membership."""

    epss: float | None = None
    kev: bool = False

    def __post_init__(self) -> None:
        validate_epss(self.epss, "Enrichment")
        require_bool(self.kev, "Enrichment.kev")


def _asset_index(assets: Iterable[AssetInfo]) -> dict[str, AssetInfo]:
    index: dict[str, AssetInfo] = {}
    for asset in assets:
        for key in (asset.id, *asset.aliases):
            index[key.strip().lower()] = asset
    return index


def authorize(
    findings: Iterable[RawFinding], assets: Iterable[AssetInfo]
) -> tuple[list[tuple[RawFinding, AssetInfo]], list[str]]:
    """Keep only findings on explicitly authorized assets.

    Returns (kept (finding, asset) pairs, sorted unique names of dropped assets).
    """
    index = _asset_index(assets)
    kept: list[tuple[RawFinding, AssetInfo]] = []
    dropped: set[str] = set()
    for finding in findings:
        info = index.get(finding.asset.strip().lower())
        if info is None or not info.authorized:
            dropped.add(finding.asset)
            continue
        kept.append((finding, info))
    return kept, sorted(dropped)


def _remediation(cve: str, kev: bool) -> str:
    text = f"Apply the vendor patch or documented mitigation for {cve}, then rescan to confirm."
    if kev:
        text += " Listed in CISA KEV: treat as known-exploited."
    return text


def _dedupe_item(
    cve: str, pairs: list[tuple[RawFinding, AssetInfo]], info: Enrichment
) -> dict:
    """Collapse every sighting of one CVE into a single row.

    - cvss: highest score any source reported
    - assets: merged, de-duplicated (case-insensitive via the asset list ids)
    - sources: every scanner that reported it
    - priority/score: taken from the worst-scoring asset
    """
    cvss_values = [f.cvss for f, _ in pairs if f.cvss is not None]
    cvss = max(cvss_values) if cvss_values else None

    scored: dict[str, tuple[Score, AssetInfo]] = {}
    for _, asset in pairs:
        scored[asset.id] = (
            score_finding(cvss, info.epss, info.kev, asset.criticality, asset.internet_facing),
            asset,
        )
    top_id = min(scored, key=lambda a: (-scored[a][0].score, a))
    top, _ = scored[top_id]
    return {
        "cve": cve,
        "asset": top_id,
        "assets": sorted(scored),
        "cvss": cvss,
        "epss": info.epss,
        "kev": info.kev,
        "priority": top.priority,
        "score": top.score,
        "remediation": _remediation(cve, info.kev),
        "due_days": DUE_DAYS[top.priority],
        "sources": sorted({f.source for f, _ in pairs}),
        "epss_weight_applied": top.epss_weight_applied,
    }


def recommended_next(items: list[dict], assets: Mapping[str, AssetInfo]) -> str:
    """ir: a KEV item on an internet-facing asset (possible past compromise).
    soar: any other P1/P2 item (automate patch/ticket/containment).
    none: otherwise."""
    for item in items:
        if item["kev"] and any(assets[a].internet_facing for a in item["assets"]):
            return "ir"
    if any(i["priority"] in ("P1", "P2") for i in items):
        return "soar"
    return "none"


def build_report(
    findings: Iterable[RawFinding],
    assets: Iterable[AssetInfo],
    enrichment: Mapping[str, Enrichment] | None = None,
    *,
    msg_id: str,
    reply_to: str,
) -> dict:
    assets = list(assets)
    enrichment = enrichment or {}
    kept, dropped = authorize(findings, assets)

    groups: dict[str, list[tuple[RawFinding, AssetInfo]]] = {}
    for pair in kept:
        groups.setdefault(pair[0].cve, []).append(pair)

    items = []
    missing_epss = []
    for cve, pairs in groups.items():
        info = enrichment.get(cve, Enrichment())
        if info.epss is None:
            missing_epss.append(cve)
        items.append(_dedupe_item(cve, pairs, info))
    items.sort(key=lambda i: sort_key(i["priority"], i["kev"], i["score"], i["cve"], i["asset"]))

    notes = []
    if dropped:
        notes.append(
            "Dropped findings on assets not in the authorized list: " + ", ".join(dropped) + "."
        )
    if missing_epss:
        notes.append(
            "No EPSS data for: " + ", ".join(sorted(missing_epss)) + " (EPSS term scored 0)."
        )
    notes.append("Passive triage of provided data only; nothing was scanned or exploited.")

    return {
        "msg_id": msg_id,
        "reply_to": reply_to,
        "from": REPORT_FROM,
        "type": REPORT_TYPE,
        "items": items,
        "recommended_next": recommended_next(items, {a.id: a for a in assets}),
        "notes": " ".join(notes),
    }
