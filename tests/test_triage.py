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
    # Absent defaults to not authorized; a non-boolean is now an error (see blocker tests below).
    assert AssetInfo.from_dict({"id": "x"}).authorized is False
    assert AssetInfo.from_dict({"id": "x", "authorized": False}).authorized is False
    assert AssetInfo.from_dict({"id": "x", "authorized": True}).authorized is True


# --- scoring ---------------------------------------------------------------


def test_heavy_multiplier_only_for_non_kev_internet_facing_with_epss():
    assert scoring.epss_weight_applies(False, True, 0.5)
    assert not scoring.epss_weight_applies(True, True, 0.5)
    assert not scoring.epss_weight_applies(False, False, 0.5)
    assert not scoring.epss_weight_applies(False, True, None)


def test_formula_matches_documented_constants():
    s = scoring.score_finding(6.0, 0.5, False, "low", True)  # raw 66.5, under the cap
    expected = (
        scoring.CVSS_POINTS * 0.6
        + scoring.EPSS_POINTS * 0.5 * scoring.EPSS_HEAVY_MULTIPLIER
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


# --- blocker 1: EPSS validation -------------------------------------------


def _write(tmp_path: Path, name: str, content: str | bytes) -> Path:
    path = tmp_path / name
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    return path


def _assert_clean_exit_2(code: int, capsys, needle: str = "") -> str:
    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""  # no partial report
    assert "Traceback" not in captured.err
    assert captured.err.startswith("ownscan-triage: ")
    assert needle in captured.err
    return captured.err


def _cli(tmp_path: Path, *extra: str) -> int:
    assets = _write(tmp_path, "assets.json", json.dumps([{"id": "a", "authorized": True}]))
    return main(["--assets", str(assets), *extra])


@pytest.mark.parametrize(
    "literal",
    ["5", "-1", "NaN", "Infinity", "-Infinity", '"0.5"', '"high"', "true", "[0.5]"],
    ids=["epss=5", "epss=-1", "epss=NaN", "epss=inf", "epss=-inf", "epss=numeric-string",
         "epss=word-string", "epss=bool", "epss=list"],
)
def test_epss_out_of_range_or_wrong_type_exits_2(tmp_path, capsys, literal):
    # json.loads accepts the NaN/Infinity literals, so these really reach the validator.
    enr = _write(tmp_path, "enr.json", '{"CVE-2099-1": {"epss": %s}}' % literal)
    code = _cli(tmp_path, "--enrichment", str(enr))
    _assert_clean_exit_2(code, capsys, "epss")


@pytest.mark.parametrize("value", ["0", "0.0", "1", "1.0", "0.37", "null"])
def test_epss_valid_values_accepted(tmp_path, value):
    enr = _write(tmp_path, "enr.json", '{"CVE-2099-1": {"epss": %s}}' % value)
    got = load_enrichment(enr, None)["CVE-2099-1"].epss
    assert got is None or 0.0 <= got <= 1.0


def test_enrichment_dataclass_validates_directly():
    with pytest.raises(ValueError):
        Enrichment(epss=float("nan"))
    with pytest.raises(ValueError):
        Enrichment(kev="false")  # type: ignore[arg-type]


# --- blocker 2: booleans ----------------------------------------------------


@pytest.mark.parametrize("literal", ['"false"', '"true"', '"no"', "0", "1", "null", "[]"])
def test_kev_must_be_real_json_boolean(tmp_path, capsys, literal):
    enr = _write(tmp_path, "enr.json", '{"CVE-2099-1": {"kev": %s}}' % literal)
    code = _cli(tmp_path, "--enrichment", str(enr))
    _assert_clean_exit_2(code, capsys, "kev")


def test_kev_real_booleans_accepted(tmp_path):
    enr = _write(tmp_path, "enr.json", '{"CVE-2099-1": {"kev": true}, "CVE-2099-2": {"kev": false}, "CVE-2099-3": {}}')
    got = load_enrichment(enr, None)
    assert got["CVE-2099-1"].kev is True
    assert got["CVE-2099-2"].kev is False and got["CVE-2099-3"].kev is False


@pytest.mark.parametrize("literal", ['"false"', '"true"', "0", "1", "null"])
def test_internet_facing_must_be_real_json_boolean(tmp_path, capsys, literal):
    assets = _write(
        tmp_path, "assets.json",
        '[{"id": "a", "authorized": true, "internet_facing": %s}]' % literal,
    )
    code = main(["--assets", str(assets)])
    _assert_clean_exit_2(code, capsys, "internet_facing")


def test_string_false_never_becomes_true():
    with pytest.raises(ValueError):
        AssetInfo.from_dict({"id": "x", "internet_facing": "false"})
    assert AssetInfo.from_dict({"id": "x", "internet_facing": False}).internet_facing is False
    assert AssetInfo.from_dict({"id": "x", "internet_facing": True}).internet_facing is True
    assert AssetInfo.from_dict({"id": "x", "exposure": "internet"}).internet_facing is True


def test_csv_has_no_boolean_columns():
    # Documented: kev / internet_facing come only from JSON, so a CSV column named kev is ignored.
    found = parse_csv("cve,asset,cvss,kev,internet_facing\nCVE-2099-0005,a,5.0,true,true\n")
    assert found == [RawFinding("CVE-2099-0005", "a", 5.0, "csv")]


# --- blocker 3: malformed input exits 2 with a clean message ---------------


def test_csv_extra_columns_exits_2(tmp_path, capsys):
    f = _write(tmp_path, "f.csv", "cve,asset,cvss\nCVE-2099-1,a,5.0,surplus\n")
    _assert_clean_exit_2(_cli(tmp_path, "--csv", str(f)), capsys, "more fields")


def test_csv_field_over_131kb_exits_2(tmp_path, capsys):
    f = _write(tmp_path, "f.csv", "cve,asset,cvss\nCVE-2099-1," + "x" * 140_000 + ",5.0\n")
    _assert_clean_exit_2(_cli(tmp_path, "--csv", str(f)), capsys, "field larger than")


def test_csv_short_row_is_still_fine():
    assert parse_csv("cve,asset,cvss\nCVE-2099-0001,a\n") == [RawFinding("CVE-2099-0001", "a", None, "csv")]


@pytest.mark.parametrize("flag", ["--ownscan"])
@pytest.mark.parametrize("body", ["null", '"text"', "42", '{"findings": null}', '{"findings": {}}'])
def test_ownscan_json_wrong_shape_exits_2(tmp_path, capsys, flag, body):
    f = _write(tmp_path, "o.json", body)
    _assert_clean_exit_2(_cli(tmp_path, flag, str(f)), capsys, "expected a JSON list")


@pytest.mark.parametrize("row", ["null", "7", '"str"', "[]"])
def test_ownscan_json_rows_must_be_objects(tmp_path, capsys, row):
    f = _write(tmp_path, "o.json", '[%s]' % row)
    _assert_clean_exit_2(_cli(tmp_path, "--ownscan", str(f)), capsys, "expected a JSON object")


@pytest.mark.parametrize("body", ["null", "[]", '"x"', "7"])
def test_enrichment_top_level_must_be_object(tmp_path, capsys, body):
    f = _write(tmp_path, "e.json", body)
    _assert_clean_exit_2(_cli(tmp_path, "--enrichment", str(f)), capsys, "expected a JSON object")


@pytest.mark.parametrize("row", ["null", "[]", "5", '"x"'])
def test_enrichment_rows_must_be_objects(tmp_path, capsys, row):
    f = _write(tmp_path, "e.json", '{"CVE-2099-1": %s}' % row)
    _assert_clean_exit_2(_cli(tmp_path, "--enrichment", str(f)), capsys, "expected a JSON object")


@pytest.mark.parametrize(
    "body",
    ["null", "[]", '{"vulnerabilities": null}', '{"vulnerabilities": {}}', '{"vulnerabilities": [null]}',
     '{"vulnerabilities": ["CVE-2099-1"]}'],
)
def test_kev_catalog_wrong_shape_exits_2(tmp_path, capsys, body):
    f = _write(tmp_path, "k.json", body)
    _assert_clean_exit_2(_cli(tmp_path, "--kev", str(f)), capsys, "expected a JSON")


@pytest.mark.parametrize("body", ["null", '"x"', "7", '{"assets": null}', '{"assets": {}}'])
def test_assets_top_level_wrong_shape_exits_2(tmp_path, capsys, body):
    f = _write(tmp_path, "a.json", body)
    _assert_clean_exit_2(main(["--assets", str(f)]), capsys, "expected a JSON list")


@pytest.mark.parametrize(
    "row, needle",
    [("null", "asset row"), ("7", "asset row"), ('"a"', "asset row"), ("[]", "asset row"),
     ("{}", "'id'"), ('{"id": 5}', "'id'"), ('{"id": "a", "aliases": "b"}', "aliases"),
     ('{"id": "a", "criticality": "urgent"}', "criticality")],
)
def test_asset_rows_must_be_valid_objects(tmp_path, capsys, row, needle):
    f = _write(tmp_path, "a.json", "[%s]" % row)
    _assert_clean_exit_2(main(["--assets", str(f)]), capsys, needle)


@pytest.mark.parametrize("flag", ["--nessus", "--openvas"])
@pytest.mark.parametrize("body", ["<ReportHost><unclosed>", "", "not xml at all", "<a></b>"])
def test_bad_xml_exits_2(tmp_path, capsys, flag, body):
    f = _write(tmp_path, "x.xml", body)
    _assert_clean_exit_2(_cli(tmp_path, flag, str(f)), capsys, "invalid XML")


def test_xml_parse_error_is_a_valueerror_not_a_bare_parseerror():
    with pytest.raises(ValueError, match="invalid XML"):
        parse_nessus("<a>")


def test_invalid_json_and_bad_encoding_exit_2(tmp_path, capsys):
    f = _write(tmp_path, "o.json", "{not json")
    _assert_clean_exit_2(_cli(tmp_path, "--ownscan", str(f)), capsys)
    g = _write(tmp_path, "b.csv", b"cve,asset\n\xff\xfe,x\n")
    _assert_clean_exit_2(_cli(tmp_path, "--csv", str(g)), capsys)


def test_deeply_nested_json_exits_2(tmp_path, capsys):
    f = _write(tmp_path, "o.json", "[" * 100_000)
    _assert_clean_exit_2(_cli(tmp_path, "--ownscan", str(f)), capsys)


def test_error_message_names_the_file(tmp_path, capsys):
    f = _write(tmp_path, "culprit.json", "null")
    err = _assert_clean_exit_2(_cli(tmp_path, "--ownscan", str(f)), capsys)
    assert "culprit.json" in err


# --- warning: score cap, KEV ordering, rounded priority --------------------


def test_score_is_capped_at_100():
    top = scoring.score_finding(10.0, 1.0, False, "critical", True)  # raw 135
    assert top.score == scoring.MAX_SCORE == 100.0
    assert top.priority == "P1"
    kev_top = scoring.score_finding(10.0, 1.0, True, "critical", True)  # raw 100 + ... = 100 cap
    assert kev_top.score <= 100.0
    for cvss in (0.0, 5.0, 10.0):
        for epss in (None, 0.0, 0.5, 1.0):
            for kev in (False, True):
                for crit in scoring.CRITICALITY_POINTS:
                    for net in (False, True):
                        assert 0.0 <= scoring.score_finding(cvss, epss, kev, crit, net).score <= 100.0


def _sorted_items(items):
    return sorted(
        items,
        key=lambda i: scoring.sort_key(i["priority"], i["kev"], i["score"], i["cve"], i["asset"]),
    )


def test_p1_non_kev_sits_above_p2_kev_in_report_order():
    # (a) Weakest possible KEV (cvss 0.1, low, internal -> P2) vs the strongest
    # possible non-KEV (capped 100 -> P1): the higher priority wins.
    assets = [
        AssetInfo("kev-host", True, "low", False),
        AssetInfo("hot-host", True, "critical", True),
    ]
    findings = [
        RawFinding("CVE-2099-0100", "kev-host", 0.1, "csv"),
        RawFinding("CVE-2099-0001", "hot-host", 10.0, "csv"),
    ]
    enrichment = {"CVE-2099-0100": Enrichment(0.0, True), "CVE-2099-0001": Enrichment(1.0, False)}
    report = build_report(findings, assets, enrichment, msg_id="m", reply_to="r")
    assert _item(report, "CVE-2099-0001")["priority"] == "P1"
    assert _item(report, "CVE-2099-0100")["priority"] == "P2"
    assert _item(report, "CVE-2099-0001")["score"] == 100.0
    assert [i["cve"] for i in report["items"]] == ["CVE-2099-0001", "CVE-2099-0100"]


def test_within_same_priority_kev_with_lower_score_sits_above_higher_scoring_non_kev():
    # (b) Both P2: KEV floor lifts the low-score KEV to P2; the non-KEV scores higher but is not KEV.
    kev = scoring.score_finding(1.0, 0.0, True, "low", False)  # 34.0, floored to P2
    non_kev = scoring.score_finding(9.0, 0.0, False, "critical", True)  # 56.0, P2
    assert kev.priority == non_kev.priority == "P2"
    assert kev.score < non_kev.score
    items = [
        {"priority": "P2", "kev": False, "score": non_kev.score, "cve": "CVE-2099-0001", "asset": "a"},
        {"priority": "P2", "kev": True, "score": kev.score, "cve": "CVE-2099-0100", "asset": "z"},
    ]
    assert [i["cve"] for i in _sorted_items(items)] == ["CVE-2099-0100", "CVE-2099-0001"]


def test_sort_ties_fall_through_to_cve_then_asset():
    # (c) Same priority, same KEV flag, same score: CVE id, then asset id.
    def row(cve, asset):
        return {"priority": "P3", "kev": False, "score": 40.0, "cve": cve, "asset": asset}
    items = [
        row("CVE-2099-0002", "a"),
        row("CVE-2099-0001", "z"),
        row("CVE-2099-0001", "b"),
        row("CVE-2099-0001", "a"),
    ]
    got = [(i["cve"], i["asset"]) for i in _sorted_items(items)]
    assert got == [
        ("CVE-2099-0001", "a"),
        ("CVE-2099-0001", "b"),
        ("CVE-2099-0001", "z"),
        ("CVE-2099-0002", "a"),
    ]


def test_sort_key_priority_beats_kev_and_score():
    rows = [
        ("P2", True, 70.0, "K", "a"),
        ("P1", False, 76.0, "N", "a"),
        ("P2", False, 74.0, "M", "a"),
        ("P3", True, 50.0, "L", "a"),
    ]
    got = [r[3] for r in sorted(rows, key=lambda r: scoring.sort_key(*r))]
    assert got == ["N", "K", "M", "L"]


def test_priority_uses_rounded_reported_score_at_75_boundary():
    # raw 74.9961 reports as 75.0 and must therefore be P1 (it used to come out P2).
    s = scoring.score_finding(10.0, 0.99987, False, "medium", False)
    assert s.score == 75.0
    assert s.priority == "P1"
    # raw 74.994 reports as 74.99: still P2.
    s = scoring.score_finding(10.0, 0.9998, False, "medium", False)
    assert s.score == 74.99
    assert s.priority == "P2"


@pytest.mark.parametrize("edge,label", [(55.0, "P2"), (35.0, "P3")])
def test_priority_thresholds_use_rounded_score(edge, label):
    # Build a raw total a hair under the threshold that rounds up onto it.
    epss = (edge - 40.0 * 0.0 - 0.0041) / 30.0  # criticality low, cvss 0 -> total = edge - 0.0041
    s = scoring.score_finding(0.0, epss, False, "low", False)
    assert s.score == edge and s.priority == label


# --- CVSS strict validation (0-10) -------------------------------------------


@pytest.mark.parametrize(
    "literal",
    ['"9.8"', '"high"', "NaN", "Infinity", "-Infinity", "11", "-5", "true", "false", "[]", "{}"],
    ids=["str-9.8", "str-word", "NaN", "inf", "-inf", "11", "-5", "true", "false", "list", "object"],
)
def test_ownscan_json_cvss_must_be_number_0_to_10(tmp_path, capsys, literal):
    f = _write(tmp_path, "o.json", '[{"cve": "CVE-2099-0001", "asset": "a", "cvss": %s}]' % literal)
    _assert_clean_exit_2(_cli(tmp_path, "--ownscan", str(f)), capsys, "cvss")


@pytest.mark.parametrize("literal,expected", [("0", 0.0), ("10", 10.0), ("9.8", 9.8), ("null", None)])
def test_ownscan_json_cvss_valid_values(tmp_path, literal, expected):
    f = _write(tmp_path, "o.json", '[{"cve": "CVE-2099-0001", "asset": "a", "cvss": %s}]' % literal)
    assert parse_ownscan_json(f.read_text())[0].cvss == expected


def test_ownscan_json_cvss_absent_is_null():
    assert parse_ownscan_json('[{"cve": "CVE-2099-0001", "asset": "a"}]')[0].cvss is None


@pytest.mark.parametrize(
    "cell",
    ["high", "nan", "inf", "-inf", "Infinity", "11", "-5", "10.1", "true", "9,8", "1_0", "0x5", "9.8.1", "1e1", "9.8E+0", "+9", "-5", "+0.5"],
)
def test_csv_cvss_invalid_exits_2(tmp_path, capsys, cell):
    f = _write(tmp_path, "f.csv", 'cve,asset,cvss\nCVE-2099-0001,a,"%s"\n' % cell)
    _assert_clean_exit_2(_cli(tmp_path, "--csv", str(f)), capsys, "cvss")


@pytest.mark.parametrize(
    "cell,expected",
    [("9.8", 9.8), ("7", 7.0), ("0", 0.0), ("10", 10.0), ("10.0", 10.0), (".5", 0.5), ("7.", 7.0), (" 9.8 ", 9.8), ("", None)],
)
def test_csv_cvss_numeric_literal_parsed_strictly(cell, expected):
    found = parse_csv('cve,asset,cvss\nCVE-2099-0001,a,"%s"\n' % cell)
    assert found[0].cvss == expected


def test_csv_without_cvss_column_is_null():
    assert parse_csv("cve,asset\nCVE-2099-0001,a\n")[0].cvss is None


def _nessus(score_xml: str) -> str:
    return (
        '<NessusClientData_v2><Report name="r"><ReportHost name="a"><ReportItem port="1">'
        "<cve>CVE-2099-0001</cve>%s</ReportItem></ReportHost></Report></NessusClientData_v2>" % score_xml
    )


def _openvas(score: str, tag: str = "severity") -> str:
    return (
        "<report><results><result><host>a</host><%s>%s</%s>"
        '<nvt><refs><ref type="cve" id="CVE-2099-0001"/></refs></nvt></result></results></report>'
        % (tag, score, tag)
    )


@pytest.mark.parametrize("bad", ["high", "nan", "inf", "-inf", "11", "-5", "10.5", "true", "9,8"])
def test_nessus_cvss_invalid_exits_2(tmp_path, capsys, bad):
    f = _write(tmp_path, "n.nessus", _nessus("<cvss3_base_score>%s</cvss3_base_score>" % bad))
    _assert_clean_exit_2(_cli(tmp_path, "--nessus", str(f)), capsys, "cvss")
    g = _write(tmp_path, "n2.nessus", _nessus("<cvss_base_score>%s</cvss_base_score>" % bad))
    _assert_clean_exit_2(_cli(tmp_path, "--nessus", str(g)), capsys, "cvss")


def test_nessus_bad_cvss3_is_not_hidden_by_valid_cvss2(tmp_path, capsys):
    f = _write(
        tmp_path, "n.nessus",
        _nessus("<cvss3_base_score>11</cvss3_base_score><cvss_base_score>7.0</cvss_base_score>"),
    )
    _assert_clean_exit_2(_cli(tmp_path, "--nessus", str(f)), capsys, "cvss")


def test_nessus_cvss_valid_and_fallback():
    assert parse_nessus(_nessus("<cvss3_base_score>9.4</cvss3_base_score>"))[0].cvss == 9.4
    assert parse_nessus(_nessus("<cvss_base_score>7.0</cvss_base_score>"))[0].cvss == 7.0
    # empty v3 element counts as absent, so v2 is used
    both = "<cvss3_base_score></cvss3_base_score><cvss_base_score>7.0</cvss_base_score>"
    assert parse_nessus(_nessus(both))[0].cvss == 7.0
    assert parse_nessus(_nessus(""))[0].cvss is None


@pytest.mark.parametrize("bad", ["high", "nan", "inf", "-inf", "11", "-5", "-0.5", "true", "1e1", "+9"])
def test_openvas_cvss_invalid_exits_2(tmp_path, capsys, bad):
    f = _write(tmp_path, "o.xml", _openvas(bad))
    _assert_clean_exit_2(_cli(tmp_path, "--openvas", str(f)), capsys, "cvss")
    g = _write(tmp_path, "o2.xml", _openvas(bad, "cvss_base").replace("<cvss_base>", "<nvt><cvss_base>").replace("</cvss_base>", "</cvss_base></nvt>"))
    assert main(["--assets", str(_write(tmp_path, "a2.json", '[{"id":"a","authorized":true}]')), "--openvas", str(g)]) == 2


def test_openvas_cvss_valid_and_missing():
    assert parse_openvas(_openvas("9.1"))[0].cvss == 9.1
    assert parse_openvas(_openvas(""))[0].cvss is None


# --- authorized must be a real JSON boolean ----------------------------------


@pytest.mark.parametrize("literal", ['"true"', '"false"', '"yes"', "1", "0", "null", "[]", "{}"])
def test_authorized_must_be_real_json_boolean(tmp_path, capsys, literal):
    f = _write(tmp_path, "a.json", '[{"id": "a", "authorized": %s}]' % literal)
    _assert_clean_exit_2(main(["--assets", str(f)]), capsys, "authorized")


def test_authorized_string_true_does_not_authorize(tmp_path, capsys):
    f = _write(tmp_path, "a.json", '[{"id": "a", "authorized": "true"}]')
    with pytest.raises(ValueError):
        AssetInfo.from_dict({"id": "a", "authorized": "true"})
    _assert_clean_exit_2(main(["--assets", str(f)]), capsys, "authorized")


def test_authorized_absent_defaults_to_not_authorized(tmp_path, capsys):
    assets = _write(tmp_path, "a.json", '[{"id": "a"}]')
    csvf = _write(tmp_path, "f.csv", "cve,asset,cvss\nCVE-2099-0001,a,5.0\n")
    assert main(["--assets", str(assets), "--csv", str(csvf)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["items"] == []  # not authorized, so the finding is dropped
    assert "a" in out["notes"]


# --- BOM handling and CSV header check ---------------------------------------


def test_bom_csv_parses(tmp_path, capsys):
    f = _write(tmp_path, "f.csv", "\ufeffcve,asset,cvss\nCVE-2099-0001,a,5.0\n")
    assert _cli(tmp_path, "--csv", str(f)) == 0
    out = json.loads(capsys.readouterr().out)
    assert [i["cve"] for i in out["items"]] == ["CVE-2099-0001"]
    assert out["items"][0]["cvss"] == 5.0


def test_bom_json_and_xml_parse(tmp_path, capsys):
    j = _write(tmp_path, "o.json", "\ufeff" + '[{"cve": "CVE-2099-0001", "asset": "a", "cvss": 5.0}]')
    assert _cli(tmp_path, "--ownscan", str(j)) == 0
    capsys.readouterr()
    x = _write(tmp_path, "n.nessus", "\ufeff" + _nessus("<cvss3_base_score>9.4</cvss3_base_score>"))
    assert _cli(tmp_path, "--nessus", str(x)) == 0
    capsys.readouterr()
    a = _write(tmp_path, "b.json", "\ufeff" + '[{"id": "a", "authorized": true}]')
    assert main(["--assets", str(a)]) == 0


@pytest.mark.parametrize(
    "body",
    ["host,cvss\na,5.0\n", "\ufeffhost,cvss\na,5.0\n", "", "cve id,asset\nCVE-2099-0001,a\n"],
    ids=["no-cve-column", "bom-no-cve-column", "empty-file", "wrong-column-name"],
)
def test_csv_without_cve_column_exits_2(tmp_path, capsys, body):
    f = _write(tmp_path, "f.csv", body)
    err = _assert_clean_exit_2(_cli(tmp_path, "--csv", str(f)), capsys, "CSV")
    assert "f.csv" in err


def test_csv_header_only_with_cve_column_is_fine(tmp_path, capsys):
    f = _write(tmp_path, "f.csv", "cve,asset,cvss\n")
    assert _cli(tmp_path, "--csv", str(f)) == 0
    assert json.loads(capsys.readouterr().out)["items"] == []


# --- CSV CVSS column priority ------------------------------------------------


def test_csv_cvss_priority_is_independent_of_header_order():
    forward = parse_csv("cve,asset,cvss3,cvss,cvss_base_score\nCVE-2099-0001,a,9.8,5.0,4.0\n")
    reversed_ = parse_csv("cvss_base_score,cvss,cvss3,asset,cve\n4.0,5.0,9.8,a,CVE-2099-0001\n")
    assert forward[0].cvss == 9.8  # v3 wins over plain cvss and v2
    assert reversed_[0].cvss == 9.8


def test_csv_cvss_plain_beats_v2_regardless_of_header_order():
    assert parse_csv("cvss_base_score,cvss,asset,cve\n4.0,5.0,a,CVE-2099-0001\n")[0].cvss == 5.0
    assert parse_csv("cvss v2.0 base score,cvss v3.0 base score,asset,cve\n4.0,9.1,a,CVE-2099-0001\n")[0].cvss == 9.1


def test_csv_blank_v3_falls_through_to_plain_then_v2():
    assert parse_csv("cve,asset,cvss3,cvss,cvss_base_score\nCVE-2099-0001,a,,5.0,4.0\n")[0].cvss == 5.0
    assert parse_csv("cve,asset,cvss3,cvss,cvss_base_score\nCVE-2099-0001,a,, ,4.0\n")[0].cvss == 4.0
    assert parse_csv("cve,asset,cvss3,cvss,cvss_base_score\nCVE-2099-0001,a,,,\n")[0].cvss is None


@pytest.mark.parametrize("bad", ["high", "11", "-5", "nan", "inf"])
def test_csv_invalid_v3_exits_2_without_fallback(tmp_path, capsys, bad):
    f = _write(tmp_path, "f.csv", "cve,asset,cvss3,cvss\nCVE-2099-0001,a,%s,5.0\n" % bad)
    _assert_clean_exit_2(_cli(tmp_path, "--csv", str(f)), capsys, "cvss")
    g = _write(tmp_path, "g.csv", "cvss,cvss3,asset,cve\n5.0,%s,a,CVE-2099-0001\n" % bad)
    _assert_clean_exit_2(_cli(tmp_path, "--csv", str(g)), capsys, "cvss")


# --- OpenVAS special results -------------------------------------------------


def _openvas_result(host: str, cve: str, severity: str, threat: str | None = None) -> str:
    threat_xml = "" if threat is None else "<threat>%s</threat>" % threat
    cve_xml = "" if not cve else '<nvt><refs><ref type="cve" id="%s"/></refs></nvt>' % cve
    if not cve:
        cve_xml = "<nvt><refs/></nvt>"
    return (
        "<result><host>%s</host><severity>%s</severity>%s%s</result>"
        % (host, severity, threat_xml, cve_xml)
    )


def _openvas_doc(*results: str) -> str:
    return "<report><results>" + "".join(results) + "</results></report>"


def test_openvas_os_detection_row_without_cve_is_skipped_and_counted(tmp_path, capsys):
    # OS Detection: no CVE, severity -1.0, threat Log. Skipped before CVSS is parsed.
    body = _openvas_doc(
        _openvas_result("a", "CVE-2099-0001", "9.1", "High"),
        _openvas_result("a", "", "-1.0", "Log"),
        _openvas_result("a", "", "0.0", "Log"),
    )
    found = parse_openvas(body)
    assert [(f.cve, f.cvss) for f in found] == [("CVE-2099-0001", 9.1)]
    assert found.skipped_no_cve == 2
    f = _write(tmp_path, "o.xml", body)
    assert _cli(tmp_path, "--openvas", str(f)) == 0
    captured = capsys.readouterr()
    assert captured.err.strip() == "ownscan-triage: %s: 2 results without a CVE skipped" % f
    assert [i["cve"] for i in json.loads(captured.out)["items"]] == ["CVE-2099-0001"]


def test_openvas_log_threat_row_with_kev_cve_is_kept_with_null_cvss(tmp_path, capsys):
    body = _openvas_doc(_openvas_result("vpn.example", "CVE-2024-3400", "0.0", "Log"))
    found = parse_openvas(body)
    assert [(f.cve, f.cvss) for f in found] == [("CVE-2024-3400", None)]
    assert found.without_severity == 1
    f = _write(tmp_path, "o.xml", body)
    code = main([
        "--openvas", str(f),
        "--assets", str(FX / "assets.json"),
        "--enrichment", str(FX / "enrichment.json"),
    ])
    assert code == 0
    captured = capsys.readouterr()
    assert "1 results without a severity" in captured.err
    item = json.loads(captured.out)["items"][0]
    assert item["cve"] == "CVE-2024-3400" and item["kev"] is True
    assert item["cvss"] is None
    assert item["priority"] in {"P1", "P2"}


@pytest.mark.parametrize("severity,threat", [("-99", None), ("-99.0", None), ("-3.0", None), ("-98", None), ("-98.0", None), ("0.0", "Debug"), ("0.0", "Error")])
def test_openvas_missing_debug_error_severity_becomes_null_and_is_kept(severity, threat):
    found = parse_openvas(_openvas_doc(_openvas_result("a", "CVE-2099-0001", severity, threat)))
    assert [(f.cve, f.cvss) for f in found] == [("CVE-2099-0001", None)]
    assert found.without_severity == 1


def test_openvas_log_severity_zero_without_threat_is_a_normal_zero():
    found = parse_openvas(_openvas_doc(_openvas_result("a", "CVE-2099-0001", "0.0")))
    assert found[0].cvss == 0.0 and found.without_severity == 0


@pytest.mark.parametrize("severity,threat", [("-1", None), ("-1.0", None), ("-1.0", "False Positive"), ("5.0", "false positive")])
def test_openvas_false_positive_is_skipped_and_counted(tmp_path, capsys, severity, threat):
    body = _openvas_doc(
        _openvas_result("a", "CVE-2099-0001", "9.1", "High"),
        _openvas_result("a", "CVE-2099-0002", severity, threat),
    )
    found = parse_openvas(body)
    assert [f.cve for f in found] == ["CVE-2099-0001"]
    assert found.skipped_false_positive == 1
    f = _write(tmp_path, "o.xml", body)
    assert _cli(tmp_path, "--openvas", str(f)) == 0
    assert "1 false-positive results skipped" in capsys.readouterr().err


def test_openvas_threat_text_wins_over_severity(tmp_path):
    # threat High with severity -1 is not a false positive: -1 is then out of range -> error.
    with pytest.raises(ValueError):
        parse_openvas(_openvas_doc(_openvas_result("a", "CVE-2099-0001", "-1.0", "High")))


@pytest.mark.parametrize("severity", ["-5", "-0.5", "-4"])
def test_openvas_minus_five_and_other_negatives_exit_2(tmp_path, capsys, severity):
    f = _write(tmp_path, "o.xml", _openvas_doc(_openvas_result("a", "CVE-2099-0001", severity, "High")))
    _assert_clean_exit_2(_cli(tmp_path, "--openvas", str(f)), capsys, "cvss")


def test_openvas_no_special_results_prints_no_note(tmp_path, capsys):
    f = _write(tmp_path, "o.xml", _openvas("9.1"))
    assert _cli(tmp_path, "--openvas", str(f)) == 0
    assert capsys.readouterr().err == ""


def test_csv_invalid_low_priority_cvss_exits_2_even_if_v3_valid(tmp_path, capsys):
    # v3 is valid, v2 is invalid: every present CVSS column is validated.
    f = _write(tmp_path, "f.csv", "cve,asset,cvss3,cvss_base_score\nCVE-2099-0001,a,9.8,11\n")
    _assert_clean_exit_2(_cli(tmp_path, "--csv", str(f)), capsys, "cvss")
    g = _write(tmp_path, "g.csv", "cvss_base_score,cvss3,asset,cve\nhigh,9.8,a,CVE-2099-0001\n")
    _assert_clean_exit_2(_cli(tmp_path, "--csv", str(g)), capsys, "cvss")
    h = _write(tmp_path, "h.csv", "cve,asset,cvss3,cvss\nCVE-2099-0001,a,9.8,nan\n")
    _assert_clean_exit_2(_cli(tmp_path, "--csv", str(h)), capsys, "cvss")


def test_csv_blank_low_priority_cvss_is_fine_when_v3_valid():
    assert parse_csv("cve,asset,cvss3,cvss_base_score\nCVE-2099-0001,a,9.8,\n")[0].cvss == 9.8


@pytest.mark.parametrize("severity", ["-2", "-2.0"])
def test_openvas_severity_minus_two_without_threat_exits_2(tmp_path, capsys, severity):
    f = _write(tmp_path, "o.xml", _openvas_doc(_openvas_result("a", "CVE-2099-0001", severity)))
    _assert_clean_exit_2(_cli(tmp_path, "--openvas", str(f)), capsys, "cvss")


def test_openvas_debug_threat_is_still_kept_as_no_severity():
    found = parse_openvas(_openvas_doc(_openvas_result("a", "CVE-2099-0001", "-2.0", "Debug")))
    assert [(f.cve, f.cvss) for f in found] == [("CVE-2099-0001", None)]


def _kev_cli(tmp_path: Path, body: str):
    f = _write(tmp_path, "o.xml", body)
    code = main([
        "--openvas", str(f),
        "--assets", str(FX / "assets.json"),
        "--enrichment", str(FX / "enrichment.json"),
    ])
    return f, code


@pytest.mark.parametrize("threat", [None, "False Positive"])
def test_openvas_false_positive_with_kev_cve_is_skipped_and_counted(tmp_path, capsys, threat):
    body = _openvas_doc(_openvas_result("vpn.example", "CVE-2024-3400", "-1.0", threat))
    found = parse_openvas(body)
    assert list(found) == [] and found.skipped_false_positive == 1
    f, code = _kev_cli(tmp_path, body)
    assert code == 0
    captured = capsys.readouterr()
    assert [i for i in json.loads(captured.out)["items"] if i["cve"] == "CVE-2024-3400"] == []
    assert "1 false-positive results skipped" in captured.err


def test_openvas_minus_99_with_kev_cve_is_kept_and_prioritized(tmp_path, capsys):
    body = _openvas_doc(_openvas_result("vpn.example", "CVE-2024-3400", "-99.0"))
    f, code = _kev_cli(tmp_path, body)
    assert code == 0
    captured = capsys.readouterr()
    items = json.loads(captured.out)["items"]
    assert len(items) == 1
    assert items[0]["cve"] == "CVE-2024-3400" and items[0]["kev"] is True
    assert items[0]["cvss"] is None
    assert items[0]["priority"] in {"P1", "P2"}
    assert "1 results without a severity" in captured.err


@pytest.mark.parametrize("severity", ["-98", "-98.0"])
def test_openvas_minus_98_with_cve_is_kept_with_null_cvss(severity):
    found = parse_openvas(_openvas_doc(_openvas_result("a", "CVE-2099-0001", severity)))
    assert [(f.cve, f.cvss) for f in found] == [("CVE-2099-0001", None)]
    assert found.without_severity == 1


@pytest.mark.parametrize("header", ["CVSS v2", "cvss v2", "Cvss V2"])
def test_csv_invalid_value_under_cvss_v2_header_exits_2(tmp_path, capsys, header):
    f = _write(tmp_path, "f.csv", "cve,asset,%s\nCVE-2099-0001,a,11\n" % header)
    _assert_clean_exit_2(_cli(tmp_path, "--csv", str(f)), capsys, "cvss")
    # also validated when a higher-priority column holds a valid score
    g = _write(tmp_path, "g.csv", "cve,asset,cvss,%s\nCVE-2099-0001,a,5.0,high\n" % header)
    _assert_clean_exit_2(_cli(tmp_path, "--csv", str(g)), capsys, "cvss")


def test_csv_cvss_v3_and_v2_headers_follow_priority():
    assert parse_csv("cve,asset,CVSS v2,CVSS v3\nCVE-2099-0001,a,4.0,9.8\n")[0].cvss == 9.8
    assert parse_csv("cve,asset,CVSS v2\nCVE-2099-0001,a,4.0\n")[0].cvss == 4.0
    with pytest.raises(ValueError):
        parse_csv("cve,asset,CVSS v3\nCVE-2099-0001,a,nan\n")
