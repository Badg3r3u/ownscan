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
import io
import json
import xml.etree.ElementTree as ET

from ownscan.triage.models import RawFinding, parse_cvss, split_cves

SOURCES = ("nessus", "openvas", "ownscan", "csv")


def _parse_xml(text: str) -> ET.Element:
    # Scan exports are untrusted input: refuse DTDs/entities (entity-expansion abuse).
    head = text.upper()
    if "<!DOCTYPE" in head or "<!ENTITY" in head:
        raise ValueError("XML with DOCTYPE/ENTITY declarations is not accepted")
    return ET.fromstring(text)


def _text(node: ET.Element | None) -> str:
    return (node.text or "").strip() if node is not None else ""


def parse_nessus(text: str) -> list[RawFinding]:
    root = _parse_xml(text)
    out: list[RawFinding] = []
    for host in root.iter("ReportHost"):
        asset = (host.get("name") or "").strip()
        if not asset:
            continue
        for item in host.iter("ReportItem"):
            cvss = parse_cvss(_text(item.find("cvss3_base_score")))
            if cvss is None:
                cvss = parse_cvss(_text(item.find("cvss_base_score")))
            cves: list[str] = []
            for node in item.findall("cve"):
                cves.extend(split_cves(_text(node)))
            for cve in dict.fromkeys(cves):
                out.append(RawFinding(cve, asset, cvss, "nessus"))
    return out


def parse_openvas(text: str) -> list[RawFinding]:
    root = _parse_xml(text)
    out: list[RawFinding] = []
    for result in root.iter("result"):
        host = result.find("host")
        # GVM puts the address in the text and may nest an <asset> element.
        asset = (host.text or "").strip() if host is not None else ""
        if not asset:
            continue
        cvss = parse_cvss(_text(result.find("severity")))
        if cvss is None:
            cvss = parse_cvss(_text(result.find("nvt/cvss_base")))
        cves: list[str] = []
        for ref in result.findall("nvt/refs/ref"):
            if (ref.get("type") or "").lower() == "cve":
                cves.extend(split_cves(ref.get("id") or ""))
        cves.extend(split_cves(_text(result.find("nvt/cve"))))
        for cve in dict.fromkeys(cves):
            out.append(RawFinding(cve, asset, cvss, "openvas"))
    return out


def parse_ownscan_json(text: str) -> list[RawFinding]:
    data = json.loads(text)
    rows = data.get("findings", []) if isinstance(data, dict) else data
    out: list[RawFinding] = []
    for row in rows:
        asset = str(row.get("asset", "")).strip()
        if not asset:
            continue
        for cve in split_cves(str(row.get("cve", ""))):
            out.append(RawFinding(cve, asset, parse_cvss(row.get("cvss")), "ownscan"))
    return out


def parse_csv(text: str) -> list[RawFinding]:
    reader = csv.DictReader(io.StringIO(text))
    out: list[RawFinding] = []
    for raw in reader:
        row = {(k or "").strip().lower(): (v or "").strip() for k, v in raw.items()}
        asset = row.get("asset") or row.get("host") or row.get("ip") or ""
        cvss = None
        for key in ("cvss", "cvss_score", "cvss_base_score", "cvss v3.0 base score"):
            cvss = parse_cvss(row.get(key))
            if cvss is not None:
                break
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
