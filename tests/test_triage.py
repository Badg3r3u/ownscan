"""Triage: parsers, cross-source dedupe, EPSS-weighted scoring, authorization.

All CVSS/EPSS/KEV numbers come from fixtures/triage and are made up for tests.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ownscan.triage import scoring
from ownscan.triage.cli import load_assets, load_enrichment, main
from ownscan.triage.models import AssetInfo, RawFinding
from ownscan.triage.parsers import (
    parse_csv,
    parse_nessus,
    parse_openvas,
    parse_ownscan_json,
)
from ownscan.triage.pipeline import Enrichment, build_report

FX = Path(__file__).resolve().parent.parent / "fixtures" / "triage"


def _read(name: str) -> str:
    return (FX / name).read_text(encoding="utf-8")


def _all_findings() -> list[RawFinding]:
    return [
        *parse_nessus(_read("nessus.nessus")),
        *parse_openvas(_read("openvas.xml")),
        *parse_ownscan_json(_read("ownscan.json")),
        *parse_csv(_read("findings.csv")),
    ]


def _report() -> dict:
    return build_report(
        _all_findings(),
        load_assets(FX / "assets.json"),
        load_enrichment(FX / "enrichment.json", None),
        msg_id="t1",
        reply_to="t0",
    )


def _item(report: dict, cve: str) -> dict:
    return next(i for i in report["items"] if i["cve"] == cve)


# --- parsers ---------------------------------------------------------------


def test_nessus_prefers_cvss3_and_skips_items_without_cve():
    found = parse_nessus(_read("nessus.nessus"))
    assert RawFinding("CVE-2023-4966", "203.0.113.10", 9.4, "nessus") in found
    assert all(f.cve.startswith("CVE-") for f in found)
    assert len(found) == 4


def test_openvas_reads_ref_and_cve_element():
    found = parse_openvas(_read("openvas.xml"))
    assert RawFinding("CVE-2024-3400", "vpn.example", 9.1, "openvas") in found
    assert RawFinding("CVE-2099-0002", "hr-db.example", 6.5, "openvas") in found


def test_ownscan_json_normalizes_case():
    found = parse_ownscan_json(_read("ownscan.json"))
    assert found[0].cve == "CVE-2023-4966" and found[0].source == "ownscan"


def test_csv_column_aliases():
    found = parse_csv("IP,CVE,CVSS Score\n10.0.0.5,CVE-2099-0002; CVE-2099-0003,5.5\n".replace("CVSS Score", "cvss_score"))
    assert [(f.cve, f.asset, f.cvss) for f in found] == [
        ("CVE-2099-0002", "10.0.0.5", 5.5),
        ("CVE-2099-0003", "10.0.0.5", 5.5),
    ]


def test_xml_with_entities_is_rejected():
    evil = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><report/>'
    with pytest.raises(ValueError):
        parse_openvas(evil)
    with pytest.raises(ValueError):
        parse_nessus(evil)


# --- dedupe ----------------------------------------------------------------


def test_cross_source_dedupe_collapses_to_one_row_per_cve():
    report = _report()
    cves = [i["cve"] for i in report["items"]]
    assert len(cves) == len(set(cves))

    row = _item(report, "CVE-2023-4966")
    # nessus (IP alias of vpn.example), ownscan (same IP), csv (web1.example)
    assert row["sources"] == ["csv", "nessus", "ownscan"]
    assert row["assets"] == ["vpn.example", "web1.example"]
    assert row["cvss"] == 9.8  # highest of 9.4 / 9.8 / 9.1

    row = _item(report, "CVE-2024-3400")
    assert row["sources"] == ["nessus", "openvas"]
    assert row["assets"] == ["vpn.example"]  # IP and hostname collapse to one asset
    assert row["cvss"] == 9.8


def test_single_source_row_lists_only_that_source():
    assert _item(_report(), "CVE-2099-0003")["sources"] == ["ownscan"]


# --- authorization ---------------------------------------------------------


def test_unauthorized_and_unknown_assets_are_dropped_and_noted():
    report = _report()
    assets = {a for i in report["items"] for a in i["assets"]}
    assert "thirdparty.example" not in assets
    assert "198.51.100.99" not in assets
    assert "thirdparty.example" in report["notes"]
    assert "198.51.100.99" in report["notes"]


def test_empty_asset_list_authorizes_nothing():
    report = build_report(_all_findings(), [], {}, msg_id="a", reply_to="b")
    assert report["items"] == []
    assert report["recommended_next"] == "none"


def test_authorized_must_be_explicit_true():
    assert AssetInfo.from_dict({"id": "x", "authorized": "yes"}).authorized is False
    assert AssetInfo.from_dict({"id": "x"}).authorized is False


# --- scoring ---------------------------------------------------------------


def test_heavy_multiplier_only_for_non_kev_internet_facing_with_epss():
    assert scoring.epss_weight_applies(False, True, 0.5)
    assert not scoring.epss_weight_applies(True, True, 0.5)
    assert not scoring.epss_weight_applies(False, False, 0.5)
    assert not scoring.epss_weight_applies(False, True, None)


def test_formula_matches_documented_constants():
    s = scoring.score_finding(8.0, 0.9, False, "low", True)
    expected = (
        scoring.CVSS_POINTS * 0.8
        + scoring.EPSS_POINTS * 0.9 * scoring.EPSS_HEAVY_MULTIPLIER
        + scoring.CRITICALITY_POINTS["low"]
        + scoring.INTERNET_FACING_POINTS
    )
    assert s.score == pytest.approx(expected, abs=0.01)
    assert s.epss_weight_applied is True


def test_high_epss_non_kev_internet_facing_outranks_low_epss_kev_low_crit():
    hot = scoring.score_finding(7.5, 0.92, False, "low", True)
    cold_kev = scoring.score_finding(10.0, 0.02, True, "low", False)
    assert hot.score > cold_kev.score
    assert hot.priority == "P1"
    assert cold_kev.priority == "P2"

    report = _report()
    order = [i["cve"] for i in report["items"]]
    assert order.index("CVE-2099-0001") < order.index("CVE-2099-0002")
    assert _item(report, "CVE-2099-0001")["epss_weight_applied"] is True
    assert _item(report, "CVE-2099-0002")["epss_weight_applied"] is False


def test_without_heavy_weight_the_kev_entry_would_win():
    # Same finding scored as internal (no weighting) falls behind the KEV entry.
    plain = scoring.score_finding(7.5, 0.92, False, "low", False)
    cold_kev = scoring.score_finding(10.0, 0.02, True, "low", False)
    assert plain.score < cold_kev.score


def test_kev_floor_priority():
    low = scoring.score_finding(1.0, 0.0, True, "low", False)
    assert low.priority == scoring.KEV_MIN_PRIORITY


def test_missing_data_scores_zero_terms_and_is_noted():
    f = [RawFinding("CVE-2099-9999", "hr-db.example", None, "csv")]
    report = build_report(
        f, load_assets(FX / "assets.json"), {}, msg_id="m", reply_to="r"
    )
    row = report["items"][0]
    assert row["cvss"] is None and row["epss"] is None and row["kev"] is False
    assert row["priority"] == "P4"
    assert "No EPSS data for: CVE-2099-9999" in report["notes"]


def test_worst_asset_drives_priority():
    assets = [
        AssetInfo("a", True, "low", False),
        AssetInfo("b", True, "low", True),
    ]
    f = [RawFinding("CVE-2099-1", "a", 7.0, "csv"), RawFinding("CVE-2099-1", "b", 7.0, "nessus")]
    row = build_report(
        f, assets, {"CVE-2099-1": Enrichment(0.9, False)}, msg_id="m", reply_to="r"
    )["items"][0]
    assert row["asset"] == "b" and row["epss_weight_applied"] is True
    assert row["assets"] == ["a", "b"]


# --- report shape / CLI ----------------------------------------------------

ITEM_KEYS = {
    "cve", "asset", "assets", "cvss", "epss", "kev", "priority", "score",
    "remediation", "due_days", "sources", "epss_weight_applied",
}


def test_report_shape():
    report = _report()
    assert set(report) == {
        "msg_id", "reply_to", "from", "type", "items", "recommended_next", "notes",
    }
    assert report["from"] == "shield-vuln" and report["type"] == "report.vuln"
    assert report["recommended_next"] in {"soar", "ir", "none"}
    for item in report["items"]:
        assert set(item) == ITEM_KEYS
        assert item["priority"] in {"P1", "P2", "P3", "P4"}
        assert item["due_days"] == scoring.DUE_DAYS[item["priority"]]
        assert isinstance(item["sources"], list) and item["sources"]
        assert isinstance(item["epss_weight_applied"], bool)


def test_schema_file_lists_the_same_item_keys():
    schema = json.loads((FX.parent.parent / "docs" / "vuln-report.schema.json").read_text())
    props = set(schema["properties"]["items"]["items"]["properties"])
    assert props == ITEM_KEYS


def test_recommended_next_ir_for_kev_on_internet_facing():
    assert _report()["recommended_next"] == "ir"


def test_cli_prints_report_json(capsys):
    code = main([
        "--nessus", str(FX / "nessus.nessus"),
        "--openvas", str(FX / "openvas.xml"),
        "--ownscan", str(FX / "ownscan.json"),
        "--csv", str(FX / "findings.csv"),
        "--assets", str(FX / "assets.json"),
        "--enrichment", str(FX / "enrichment.json"),
        "--msg-id", "m1", "--reply-to", "m0",
    ])
    assert code == 0
    out = json.loads(capsys.readouterr().out)
    assert out["msg_id"] == "m1" and out["reply_to"] == "m0"


def test_cli_bad_input_exits_2(capsys):
    assert main(["--assets", str(FX / "missing.json")]) == 2
