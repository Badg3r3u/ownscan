"""`ownscan-triage`: dedupe and prioritize scan exports from local files.

No network access: EPSS/KEV data comes from local JSON files you supply.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ownscan.triage.models import AssetInfo, RawFinding
from ownscan.triage.parsers import PARSERS
from ownscan.triage.pipeline import Enrichment, build_report


def load_assets(path: Path) -> list[AssetInfo]:
    data = json.loads(path.read_text(encoding="utf-8"))
    rows = data.get("assets", []) if isinstance(data, dict) else data
    return [AssetInfo.from_dict(row) for row in rows]


def load_enrichment(
    enrichment_path: Path | None, kev_path: Path | None
) -> dict[str, Enrichment]:
    """enrichment JSON: {"CVE-...": {"epss": 0.42, "kev": false}}.
    kev catalog JSON: CISA's {"vulnerabilities": [{"cveID": "CVE-..."}]}."""
    result: dict[str, Enrichment] = {}
    if enrichment_path:
        data = json.loads(enrichment_path.read_text(encoding="utf-8"))
        for cve, row in data.items():
            if cve.startswith("_"):  # e.g. "_comment" labels in fixtures
                continue
            epss = row.get("epss")
            result[cve.upper()] = Enrichment(
                epss=float(epss) if epss is not None else None,
                kev=bool(row.get("kev", False)),
            )
    if kev_path:
        catalog = json.loads(kev_path.read_text(encoding="utf-8"))
        for entry in catalog.get("vulnerabilities", []):
            cve = str(entry.get("cveID", "")).upper()
            if cve:
                current = result.get(cve, Enrichment())
                result[cve] = Enrichment(epss=current.epss, kev=True)
    return result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ownscan-triage",
        description=(
            "Passively dedupe and prioritize vulnerability findings from local "
            "scan exports. Findings on assets not marked authorized are dropped."
        ),
    )
    for source in PARSERS:
        parser.add_argument(
            f"--{source}", action="append", default=[], type=Path, metavar="FILE",
            help=f"{source} export (repeatable)",
        )
    parser.add_argument("--assets", required=True, type=Path, help="Authorized asset list JSON")
    parser.add_argument("--enrichment", type=Path, help="EPSS/KEV JSON keyed by CVE")
    parser.add_argument("--kev", type=Path, help="CISA KEV catalog JSON")
    parser.add_argument("--msg-id", default="local-triage")
    parser.add_argument("--reply-to", default="local-triage")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    findings: list[RawFinding] = []
    try:
        for source, parse in PARSERS.items():
            for path in getattr(args, source):
                findings.extend(parse(path.read_text(encoding="utf-8")))
        assets = load_assets(args.assets)
        enrichment = load_enrichment(args.enrichment, args.kev)
    except (OSError, ValueError, KeyError) as exc:
        print(f"ownscan-triage: {exc}", file=sys.stderr)
        return 2
    report = build_report(
        findings, assets, enrichment, msg_id=args.msg_id, reply_to=args.reply_to
    )
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
