#!/usr/bin/env python3
"""
Run the Form 990 stress matrix in tests/stress_test_990.csv.

Each row describes either:
  * xml_cash / xml_taxyear / xml_mapping_file / xml_schedule_l / engine_* :
    a synthetic Form 990 XML return parsed with parser.parse_form990_xml and,
    when expect_rule is set, evaluated with engine.evaluate.
  * csv_number / csv_duplicate :
    a one- or two-row long-format CSV parsed with parser.parse_csv.

Usage (from the repo root):
    python tests/run_stress_test.py
"""

from __future__ import annotations

import csv
import json
import os
import shutil
import sys
import tempfile
from decimal import Decimal
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import engine  # noqa: E402
import parser as rji_parser  # noqa: E402

CSV_PATH = Path(__file__).resolve().parent / "stress_test_990.csv"
CONFIG_DIR = ROOT / "config"

XML_DEFAULTS = {
    "functional_program_expenses": "3600000",
    "total_functional_expenses": "4800000",
    "voting_members_total": "9",
    "voting_members_independent": "4",
    "total_revenue": "5000000",
    "marketable_securities": "100000",
    "total_expenses": "4800000",
    "unrestricted_net_assets": "1000000",
    "unrestricted_net_assets_prior": "1500000",
}


def _s(row: dict, key: str) -> str:
    return (row.get(key) or "").strip()


def _bool(row: dict, key: str) -> bool:
    return _s(row, key).lower() == "true"


def _split_list(text: str) -> list[str]:
    return [p.strip() for p in text.split(";") if p.strip()]


def _write_config(tmp: Path, case_id: str, row: dict, scenario: str) -> str:
    """Return a mapping_config_path: the repo config dir, a temp dir of
    per-year maps, or a single combined JSON file.

    mapping_years="GAP:2023;2025" synthesises maps for those years by cloning the
    2024 map under each requested year key (used to test a true gap year)."""
    raw_years = _s(row, "mapping_years")
    if not raw_years:
        return str(CONFIG_DIR)
    if raw_years.startswith("GAP:"):
        cfg_dir = tmp / f"{case_id}_config"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        for year in _split_list(raw_years[4:]):
            data = json.loads((CONFIG_DIR / "form990_label_map.2024.json").read_text(encoding="utf-8"))
            section = data.pop("2024")
            data["form_year"] = year
            data[year] = section
            (cfg_dir / f"form990_label_map.{year}.json").write_text(
                json.dumps(data, indent=2), encoding="utf-8")
        return str(cfg_dir)
    years = _split_list(raw_years)
    if scenario == "xml_mapping_file":
        combined: dict = {}
        for year in years:
            src = CONFIG_DIR / f"form990_label_map.{year}.json"
            combined.update(json.loads(src.read_text(encoding="utf-8")))
        out = tmp / f"{case_id}_maps.json"
        out.write_text(json.dumps(combined, indent=2), encoding="utf-8")
        return str(out)
    cfg_dir = tmp / f"{case_id}_config"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    for year in years:
        src = CONFIG_DIR / f"form990_label_map.{year}.json"
        shutil.copyfile(src, cfg_dir / src.name)
    return str(cfg_dir)


def _xml_value(row: dict, key: str) -> str:
    text = _s(row, key)
    return text if text != "" else XML_DEFAULTS[key]


def _build_xml(row: dict) -> str:
    tax_year = _s(row, "tax_year")
    tax_year_el = "" if tax_year == "<omit>" else f"<TaxYr>{escape(tax_year)}</TaxYr>"

    def cash_group(tag: str, value_key: str, omit_key: str) -> str:
        if _bool(row, omit_key):
            return ""
        return f"<{tag}><EOYAmt>{escape(_s(row, value_key))}</EOYAmt></{tag}>"

    cash = (
        cash_group("CashNonInterestBearingGrp", "noninterest_eoy", "omit_noninterest")
        + cash_group("SavingsAndTempCashInvstGrp", "savings_eoy", "omit_savings")
    )
    schedule_l = ""
    if _bool(row, "schedule_l_present"):
        schedule_l = (
            "<IRS990ScheduleL><BusTrInvolvingInterestedPrsnGrp>"
            "<TransactionAmt>150000</TransactionAmt>"
            "</BusTrInvolvingInterestedPrsnGrp></IRS990ScheduleL>"
        )
    v = lambda k: escape(_xml_value(row, k))  # noqa: E731
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Return xmlns="http://www.irs.gov/efile" returnVersion="2024v5.1">'
        "<ReturnHeader>"
        f"{tax_year_el}"
        "<Filer><BusinessName><BusinessNameLine1Txt>Stress Test Nonprofit"
        "</BusinessNameLine1Txt></BusinessName></Filer>"
        "</ReturnHeader>"
        "<ReturnData><IRS990>"
        f"<CYTotalRevenueAmt>{v('total_revenue')}</CYTotalRevenueAmt>"
        f"<CYTotalExpensesAmt>{v('total_expenses')}</CYTotalExpensesAmt>"
        f"<VotingMembersGoverningBodyCnt>{v('voting_members_total')}</VotingMembersGoverningBodyCnt>"
        f"<VotingMembersIndependentCnt>{v('voting_members_independent')}</VotingMembersIndependentCnt>"
        "<TotalFunctionalExpensesGrp>"
        f"<TotalAmt>{v('total_functional_expenses')}</TotalAmt>"
        f"<ProgramServicesAmt>{v('functional_program_expenses')}</ProgramServicesAmt>"
        "</TotalFunctionalExpensesGrp>"
        f"{cash}"
        f"<InvestmentsPubTradedSecGrp><EOYAmt>{v('marketable_securities')}</EOYAmt>"
        "</InvestmentsPubTradedSecGrp>"
        "<NoDonorRestrictionNetAssetsGrp>"
        f"<BOYAmt>{v('unrestricted_net_assets_prior')}</BOYAmt>"
        f"<EOYAmt>{v('unrestricted_net_assets')}</EOYAmt>"
        "</NoDonorRestrictionNetAssetsGrp>"
        "</IRS990>"
        f"{schedule_l}"
        "</ReturnData></Return>"
    )


def _write_csv_input(path: Path, row: dict) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["entity_name", "line_item", "value", "period", "unit", "page", "section"])
        item = _s(row, "line_item")
        period = _s(row, "tax_year")
        w.writerow(["Stress Test Org", item, _s(row, "value"), period, "USD", "3", "Stress"])
        if _s(row, "value2") != "" or "duplicate" in _s(row, "case_id"):
            w.writerow(["Stress Test Org", item, _s(row, "value2"), period, "USD", "3", "Stress"])


def _all_text(stmt: dict) -> str:
    notes = [str(n.get("message", "")) for n in (stmt.get("filing_notes") or [])
             if isinstance(n, dict)]
    reasons = [str(e.get("reason", "")) for e in (stmt.get("input_validation_errors") or [])]
    return " ".join(notes + reasons)


def check_statement(stmt: dict, row: dict, problems: list[str]) -> None:
    cid = _s(row, "case_id")

    def fail(msg: str) -> None:
        problems.append(f"{cid}: {msg}")

    status = _s(row, "expect_status")
    if status and stmt.get("status") != status:
        fail(f"status {stmt.get('status')!r} != expected {status!r}; "
             f"errors={stmt.get('input_validation_errors')}")

    expected_missing = sorted(_split_list(_s(row, "expect_missing")))
    actual_missing = sorted(str(m) for m in (stmt.get("missing_fields") or []))
    if actual_missing != expected_missing:
        fail(f"missing_fields {actual_missing} != expected {expected_missing}")

    key = _s(row, "expect_key")
    if key:
        items = stmt.get("line_items") or {}
        if key not in items:
            fail(f"expected line item {key!r} not present; items={sorted(items)}")
        elif _s(row, "expect_value") != "":
            actual = items[key].get("value")
            try:
                ok = Decimal(str(actual)) == Decimal(_s(row, "expect_value"))
            except Exception:
                ok = False
            if not ok:
                fail(f"{key} value {actual!r} != expected {_s(row, 'expect_value')!r}")

    lmy = _s(row, "expect_label_map_year")
    if lmy == "NONE":
        if stmt.get("label_map_year") is not None:
            fail(f"label_map_year {stmt.get('label_map_year')!r} should be None")
    elif lmy and stmt.get("label_map_year") != lmy:
        fail(f"label_map_year {stmt.get('label_map_year')!r} != {lmy!r}")

    sl = _s(row, "expect_schedule_l_filed")
    if sl == "NONE":
        if stmt.get("schedule_l_filed") is not None:
            fail(f"schedule_l_filed {stmt.get('schedule_l_filed')!r} should be None")
    elif sl in {"true", "false"}:
        expected_sl = sl == "true"
        if stmt.get("schedule_l_filed") is not expected_sl:
            fail(f"schedule_l_filed {stmt.get('schedule_l_filed')!r} != {expected_sl}")
        if expected_sl and "Not filed in this XML" in _all_text(stmt):
            fail("Schedule L is present but output claims 'Not filed in this XML'")

    expected_codes = set(_split_list(_s(row, "expect_error_code")))
    actual_codes = {str(e.get("code")) for e in (stmt.get("input_validation_errors") or [])}
    if actual_codes != expected_codes:
        fail(f"validation codes {sorted(actual_codes)} != expected {sorted(expected_codes)}")

    needle = _s(row, "expect_text_contains")
    if needle and needle not in _all_text(stmt):
        fail(f"expected text {needle!r} not found in notes/errors: {_all_text(stmt)[:300]!r}")


def check_engine(stmt: dict, row: dict, problems: list[str]) -> None:
    cid = _s(row, "case_id")
    rule = _s(row, "expect_rule")
    if not rule:
        return

    def fail(msg: str) -> None:
        problems.append(f"{cid}: engine {msg}")

    try:
        result = engine.evaluate(stmt)
    except Exception as exc:  # noqa: BLE001
        fail(f"evaluate raised {type(exc).__name__}: {exc}")
        return
    finding = next((f for f in result.get("findings", []) if f.get("rule_id") == rule), None)
    if finding is None:
        fail(f"finding {rule} not returned")
        return
    fs = _s(row, "expect_finding_status")
    if fs and finding.get("finding_status") != fs:
        fail(f"{rule} finding_status {finding.get('finding_status')!r} != {fs!r}")
    comp_name = _s(row, "expect_component")
    if comp_name:
        comp = (finding.get("calculation") or {}).get("intermediate", {}).get(comp_name)
        if not isinstance(comp, dict):
            fail(f"{rule} component {comp_name!r} not found")
        else:
            cs = _s(row, "expect_component_status")
            if cs and comp.get("status") != cs:
                fail(f"{rule}.{comp_name} status {comp.get('status')!r} != {cs!r}")
            er = _s(row, "expect_result")
            if er:
                try:
                    ok = abs(float(comp.get("result")) - float(er)) <= 1e-9
                except (TypeError, ValueError):
                    ok = False
                if not ok:
                    fail(f"{rule}.{comp_name} result {comp.get('result')!r} != expected {er!r}")
    codes = {str(e.get("code")) for e in (finding.get("input_validation_errors") or [])}
    expected_engine_err = _s(row, "expect_engine_error")
    if expected_engine_err:
        if expected_engine_err not in codes:
            fail(f"{rule} errors {sorted(codes)} missing {expected_engine_err!r}")
    elif codes:
        fail(f"{rule} unexpected engine errors {sorted(codes)}")


def main() -> int:
    with CSV_PATH.open(newline="", encoding="utf-8-sig") as fh:
        rows = list(csv.DictReader(fh))
    if not rows:
        print("No stress cases found")
        return 1

    failures: dict[str, list[str]] = {}
    with tempfile.TemporaryDirectory() as tmp_name:
        tmp = Path(tmp_name)
        for idx, row in enumerate(rows, start=1):
            cid = _s(row, "case_id") or f"row{idx}"
            scenario = _s(row, "scenario")
            problems: list[str] = []
            if scenario in {"csv_number", "csv_duplicate"}:
                path = tmp / f"{cid}.csv"
                _write_csv_input(path, row)
                stmt = rji_parser.parse_csv(str(path), f"{cid}.csv")
                stmt = stmt.to_dict()
            else:
                path = tmp / f"{cid}.xml"
                path.write_text(_build_xml(row), encoding="utf-8")
                cfg = _write_config(tmp, cid, row, scenario)
                stmt = rji_parser.parse_form990_xml(str(path), None, cfg).to_dict()
                tax_year = _s(row, "tax_year")
                if len(tax_year) == 4 and tax_year.isdigit():
                    if stmt.get("tax_year") != tax_year:
                        problems.append(
                            f"{cid}: tax_year {stmt.get('tax_year')!r} != {tax_year!r}")
                elif stmt.get("tax_year") is not None:
                    problems.append(
                        f"{cid}: malformed/missing TaxYr should leave tax_year None, "
                        f"got {stmt.get('tax_year')!r}")
            check_statement(stmt, row, problems)
            check_engine(stmt, row, problems)
            if problems:
                failures[cid] = problems

    total = len(rows)
    print(f"Stress-test matrix: {CSV_PATH.name}")
    print(f"Scenarios: {total} | passed: {total - len(failures)} | failed: {len(failures)}")
    for cid in failures:
        print(f"\nFAIL {cid}")
        for msg in failures[cid]:
            print(f"  - {msg}")
    if failures:
        print("\nSTRESS TEST FAILED")
        return 1
    print("\nSTRESS TEST PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
