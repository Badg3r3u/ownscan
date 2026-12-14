"""`ownscan-triage`: dedupe and prioritize scan exports from local files.

No network access: EPSS/KEV data comes from local JSON files you supply.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from ownscan.triage.models import (
    AssetInfo,
    InputError,
    RawFinding,
    require_bool,
    require_list,
    require_object,
    validate_epss,
)
from ownscan.triage.parsers import PARSERS
from ownscan.triage.pipeline import Enrichment, build_report


# Everything bad input can raise. Anything else is a bug and should show a traceback.
INPUT_ERRORS = (OSError, ValueError, csv.Error, ET.ParseError, RecursionError)


@contextmanager
def _input_file(path: Path) -> Iterator[None]:
    """Re-raise input problems as InputError that names the offending file."""
    try:
        yield
    except OSError:
        raise  # already names the path
    except INPUT_ERRORS as exc:
        raise InputError(f"{path}: {exc or type(exc).__name__}") from exc


def load_assets(path: Path) -> list[AssetInfo]:
    with _input_file(path):
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        if isinstance(data, dict):
            rows = require_list(data.get("assets", []), "assets file 'assets'")
        else:
            rows = require_list(data, "assets file top level")
        return [AssetInfo.from_dict(row) for row in rows]


def load_enrichment(
    enrichment_path: Path | None, kev_path: Path | None
) -> dict[str, Enrichment]:
    """enrichment JSON: {"CVE-...": {"epss": 0.42, "kev": false}}.
    kev catalog JSON: CISA's {"vulnerabilities": [{"cveID": "CVE-..."}]}.

    `epss` must be null/absent or a real number in [0, 1] (not a string, NaN or inf).
    `kev` must be absent or a real JSON boolean (true/false), never a string or 0/1.
    """
    result: dict[str, Enrichment] = {}
    if enrichment_path:
        with _input_file(enrichment_path):
            data = require_object(
                json.loads(enrichment_path.read_text(encoding="utf-8-sig")), "enrichment file"
            )
            for cve, row in data.items():
                if cve.startswith("_"):  # e.g. "_comment" labels in fixtures
                    continue
                where = f"enrichment {cve!r}"
                row = require_object(row, where)
                result[cve.upper()] = Enrichment(
                    epss=validate_epss(row.get("epss"), where),
                    kev=require_bool(row["kev"], f"{where}: kev") if "kev" in row else False,
                )
    if kev_path:
        with _input_file(kev_path):
            catalog = require_object(
                json.loads(kev_path.read_text(encoding="utf-8-sig")), "KEV catalog"
            )
            entries = require_list(catalog.get("vulnerabilities", []), "KEV catalog 'vulnerabilities'")
            for n, entry in enumerate(entries, 1):
                entry = require_object(entry, f"KEV catalog entry #{n}")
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
                with _input_file(path):
                    parsed = parse(path.read_text(encoding="utf-8-sig"))
                    findings.extend(parsed)
                    for attr, label in (
                        ("skipped_no_cve", "results without a CVE skipped"),
                        ("skipped_false_positive", "false-positive results skipped"),
                        ("without_severity", "results without a severity"),
                    ):
                        count = getattr(parsed, attr, 0)
                        if count:
                            print(f"ownscan-triage: {path}: {count} {label}", file=sys.stderr)
        assets = load_assets(args.assets)
        enrichment = load_enrichment(args.enrichment, args.kev)
    except INPUT_ERRORS as exc:
        print(f"ownscan-triage: {exc}", file=sys.stderr)
        return 2
    report = build_report(
        findings, assets, enrichment, msg_id=args.msg_id, reply_to=args.reply_to
    )
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
