"""Parsers that normalize scan exports to `RawFinding` (cve, asset, cvss, source).

Supported inputs (all read from local files, nothing is fetched):

- Nessus v2 `.nessus` XML   -> `parse_nessus`
- OpenVAS / GVM report XML   -> `parse_openvas`
- ownscan triage JSON        -> `parse_ownscan_json` (list of {cve, asset, cvss})
- Generic CSV                -> `parse_csv` (columns: cve, asset|host|ip, cvss)

Findings with no CVE id are skipped (there is nothing to dedupe or enrich on).
"""

from __future__ import annotations

import csv
import re
import io
import json
import xml.etree.ElementTree as ET

from ownscan.triage.models import (
    InputError,
    RawFinding,
    parse_cvss_text,
    require_list,
    require_object,
    split_cves,
    validate_cvss_number,
)

SOURCES = ("nessus", "openvas", "ownscan", "csv")


def _parse_xml(text: str) -> ET.Element:
    # Scan exports are untrusted input: refuse DTDs/entities (entity-expansion abuse).
    head = text.upper()
    if "<!DOCTYPE" in head or "<!ENTITY" in head:
        raise InputError("XML with DOCTYPE/ENTITY declarations is not accepted")
    try:
        return ET.fromstring(text)
    except ET.ParseError as exc:
        raise InputError(f"invalid XML: {exc}") from exc


def _text(node: ET.Element | None) -> str:
    return (node.text or "").strip() if node is not None else ""


def _nessus_cvss(item: ET.Element, where: str) -> float | None:
    """CVSS v3 if present, else v2. An empty element counts as absent."""
    for tag in ("cvss3_base_score", "cvss_base_score"):
        text = _text(item.find(tag))
        if text:
            return parse_cvss_text(text, f"{where} <{tag}>")
    return None


def parse_nessus(text: str) -> list[RawFinding]:
    root = _parse_xml(text)
    out: list[RawFinding] = []
    for h, host in enumerate(root.iter("ReportHost"), 1):
        asset = (host.get("name") or "").strip()
        if not asset:
            continue
        for i, item in enumerate(host.iter("ReportItem"), 1):
            cvss = _nessus_cvss(item, f"nessus host #{h} item #{i}")
            cves: list[str] = []
            for node in item.findall("cve"):
                cves.extend(split_cves(_text(node)))
            for cve in dict.fromkeys(cves):
                out.append(RawFinding(cve, asset, cvss, "nessus"))
    return out


class Findings(list):
    """Parser result: a list of RawFinding plus counts of special OpenVAS results."""

    skipped_no_cve: int = 0
    skipped_false_positive: int = 0
    without_severity: int = 0


# GVM severity markers (gvmd src/manage_utils.h): LOG 0.0, FP -1.0, ERROR -3.0,
# MISSING -99.0, UNDEFINED -98.0. The old DEBUG -2.0 is no longer a gvmd constant,
# so -2 with no threat text is an error; a "Debug" threat is still no-severity.
OPENVAS_FP = -1.0
OPENVAS_NO_SEVERITY = (-3.0, -98.0, -99.0)
_NO_SEVERITY_THREATS = frozenset({"log", "debug", "error"})
_SIGNED_NUMBER_RE = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)")


def _openvas_severity_number(text: str) -> float | None:
    if text and _SIGNED_NUMBER_RE.fullmatch(text):
        return float(text)
    return None


def parse_openvas(text: str) -> Findings:
    root = _parse_xml(text)
    out = Findings()
    for n, result in enumerate(root.iter("result"), 1):
        cves: list[str] = []
        for ref in result.findall("nvt/refs/ref"):
            if (ref.get("type") or "").lower() == "cve":
                cves.extend(split_cves(ref.get("id") or ""))
        cves.extend(split_cves(_text(result.find("nvt/cve"))))
        cves = list(dict.fromkeys(cves))
        if not cves:  # nothing to dedupe or enrich on; skip before looking at CVSS
            out.skipped_no_cve += 1
            continue

        threat = _text(result.find("threat")).lower()
        severity_text = _text(result.find("severity"))
        marker = _openvas_severity_number(severity_text)
        if threat == "false positive" or (not threat and marker == OPENVAS_FP):
            out.skipped_false_positive += 1
            continue

        host = result.find("host")
        # GVM puts the address in the text and may nest an <asset> element.
        asset = (host.text or "").strip() if host is not None else ""
        if not asset:
            continue

        if threat in _NO_SEVERITY_THREATS or (not threat and marker in OPENVAS_NO_SEVERITY):
            # Log/Debug/Error carry no vulnerability severity: keep the CVE, CVSS unknown.
            out.without_severity += 1
            for cve in cves:
                out.append(RawFinding(cve, asset, None, "openvas"))
            continue

        cvss = None
        if severity_text:
            # Signed text is only valid for the markers handled above.
            if severity_text[:1] in "+-":
                raise InputError(
                    f"openvas result #{n} <severity>: cvss must be a number between 0 and 10, "
                    f"got {severity_text!r}"
                )
            cvss = parse_cvss_text(severity_text, f"openvas result #{n} <severity>")
        if cvss is None:
            base = _text(result.find("nvt/cvss_base"))
            if base:
                cvss = parse_cvss_text(base, f"openvas result #{n} <nvt/cvss_base>")
        for cve in cves:
            out.append(RawFinding(cve, asset, cvss, "openvas"))
    return out


def parse_ownscan_json(text: str) -> list[RawFinding]:
    data = json.loads(text)
    if isinstance(data, dict):
        rows = require_list(data.get("findings", []), "ownscan JSON 'findings'")
    else:
        rows = require_list(data, "ownscan JSON top level")
    out: list[RawFinding] = []
    for n, row in enumerate(rows, 1):
        row = require_object(row, f"ownscan JSON finding #{n}")
        asset = str(row.get("asset", "")).strip()
        if not asset:
            continue
        for cve in split_cves(str(row.get("cve", ""))):
            cvss = validate_cvss_number(row.get("cvss"), f"ownscan JSON finding #{n}")
            out.append(RawFinding(cve, asset, cvss, "ownscan"))
    return out


def _csv_rows(text: str):
    """Yield (line_no, row) and turn csv/shape problems into InputError."""
    reader = csv.DictReader(io.StringIO(text))
    try:
        header = reader.fieldnames
    except csv.Error as exc:
        raise InputError(f"invalid CSV header: {exc}") from exc
    if header is None:
        raise InputError("invalid CSV: file is empty (no header row)")
    if "cve" not in {(h or "").strip().lower() for h in header}:
        raise InputError("invalid CSV: no 'cve' column in the header")
    while True:
        try:
            raw = next(reader)
        except StopIteration:
            return
        except csv.Error as exc:  # e.g. a field over csv.field_size_limit (131072 chars)
            raise InputError(f"invalid CSV near line {reader.line_num}: {exc}") from exc
        if None in raw:  # more cells than header columns: DictReader files them under None
            raise InputError(
                f"invalid CSV at line {reader.line_num}: row has more fields than the header"
            )
        yield reader.line_num, raw


# CVSS column priority, independent of header order: v3, then plain cvss, then v2.
CSV_CVSS_PRIORITY = (
    ("cvss3", "cvss_v3", "cvss3_base_score", "cvss v3.0 base score", "cvss v3"),  # v3
    ("cvss", "cvss_score"),  # plain
    ("cvss_base_score", "cvss2", "cvss_v2", "cvss2_base_score", "cvss v2.0 base score", "cvss v2"),  # v2
)


def _csv_cvss(row: dict, line: int) -> float | None:
    """Pick the CVSS value by CSV_CVSS_PRIORITY.

    A present but blank column falls through to the next group; a present but
    invalid value raises InputError with no fallback (same as Nessus). Every
    present, non-blank CVSS column is validated, whatever its priority.
    """
    # Validate every present CVSS column first: an invalid value anywhere is an
    # error, even if a higher-priority column holds a valid score. Blank is fine.
    for group in CSV_CVSS_PRIORITY:
        for key in group:
            if row.get(key):
                parse_cvss_text(row[key], f"CSV line {line} column {key!r}")
    for group in CSV_CVSS_PRIORITY:
        for key in group:
            if row.get(key):
                return parse_cvss_text(row[key], f"CSV line {line} column {key!r}")
    return None


def parse_csv(text: str) -> list[RawFinding]:
    out: list[RawFinding] = []
    for line, raw in _csv_rows(text):
        row = {(k or "").strip().lower(): (v or "").strip() for k, v in raw.items()}
        asset = row.get("asset") or row.get("host") or row.get("ip") or ""
        cvss = _csv_cvss(row, line)
        if not asset:
            continue
        for cve in split_cves(row.get("cve", "")):
            out.append(RawFinding(cve, asset, cvss, "csv"))
    return out


PARSERS = {
    "nessus": parse_nessus,
    "openvas": parse_openvas,
    "ownscan": parse_ownscan_json,
    "csv": parse_csv,
}
