#!/usr/bin/env python3
"""
parser.py: input normalizer for the forensic accounting lead-generator.

Implements the input side of LOGIC.md v1.8. This module extracts and normalizes
data only. It computes no ratios, scores, or severities.

Conventions
-----------
* Raw numbers are never scaled, rounded, or imputed. Parentheses become a
  negative sign ("(350,000)" -> -350000), and "$" and thousands separators are
  stripped. The original cell text is kept in `raw_text`. A "unit" label is
  informational only; "in thousands" is NOT applied.
* Period suffixes: when periods are known, the latest period gets `_t`, the
  prior period `_t1`, then `_t2`, and so on. An explicit suffix in a header or
  key (e.g. `net_income_t1`) always wins. Canonical bases follow LOGIC.md
  inputs, with one open inconsistency: LOGIC.md uses `revenue_t` in GAAP-02
  but `rev_t` in GAAP-03. This parser emits `revenue`; the engine must map it.
* `periods` is ordered latest first, so index 0 is `t` and index 1 is `t1`.
* human_confirmed: True for deterministic extraction (csv, xml); always False
  for pdf_llm. The engine must block computation on unconfirmed items.
* Missing or invalid values are never guessed. They are listed in
  `missing_fields` and `input_validation_errors` using the LOGIC.md v1.8 code
  vocabulary.
* Optional hardening: if `defusedxml` is installed it is used for XML parsing.

Form 990 mapping config. Form 990 maps are keyed by form_year:
{
  "2023": {
    "namespaces": {"irs": "http://www.irs.gov/efile"},
    "entity_name_xpath": "irs:ReturnHeader/irs:Filer/irs:BusinessName/irs:BusinessNameLine1Txt",
    "fields": {
      "total_revenue": {"xpath": "irs:ReturnData/irs:IRS990/<element>",
                        "unit": "USD", "page": 1, "section": "Part I"}
    }
  }
}
The config path may be a single JSON file holding one or more years, or a
directory of per-year files (config/form990_label_map.<YYYY>.json). The repo
ships the directory form. XPaths are relative to the XML root element (no
leading "/"). Element names must be verified against the IRS schema for each
form_year allowed by the IRS e-file schema. A field spec may also carry:
  * "xpath_aggregate": [xpath, ...]  sum several elements into one value
    (absent elements are skipped; a present, non-numeric element refuses the
    whole field rather than reporting a partial total)
  * "schedule_l_fields": true        marks a Schedule L key; when the XML has
    no <IRS990ScheduleL> the key is reported as "Not filed in this XML" and is
    not counted in missing_fields
"""

from __future__ import annotations

import csv
import json
import math
import os
import re
import sys
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any, Dict, List, Optional, Tuple, Union

try:  # optional hardening
    from defusedxml import ElementTree as _SafeET  # type: ignore
except ImportError:  # pragma: no cover
    _SafeET = None

__all__ = [
    "StatementInput",
    "parse_csv",
    "parse_form990_xml",
    "wrap_pdf_llm_extraction",
    "resolve_key",
    "parse_number",
    "available_map_years",
]


_HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_MAPPING_PATH = (os.path.join(_HERE, "config")
                        if os.path.isdir(os.path.join(_HERE, "config"))
                        else os.path.join("config", "form_990_mappings.json"))
_FILING_TYPES = ("GAAP_3_STATEMENT", "IRS_FORM_990")


def available_map_years(mapping_config_path: str = DEFAULT_MAPPING_PATH) -> List[str]:
    """Tax years that have a shipped label map. Used by the UI and tests."""
    return _available_map_years(mapping_config_path)

# ----------------------------------------------------------------------------
# Canonical keys and header aliases (normalized: lowercase, underscores)
# ----------------------------------------------------------------------------

def normalize_name(text: Any) -> str:
    """Lowercase; collapse every non-alphanumeric run into one underscore."""
    return re.sub(r"[^a-z0-9]+", "_", str(text).strip().lower()).strip("_")


_ALIASES: Dict[str, List[str]] = {
    # GAAP statement inputs
    "operating_cash_flow": [
        "cfo", "cash_flow_from_operations", "cash_from_operations",
        "net_cash_from_operating_activities",
        "net_cash_provided_by_operating_activities",
    ],
    "net_income": ["net_profit", "net_earnings", "profit_after_tax"],
    "net_income_from_cont_ops": [
        "net_income_from_continuing_operations",
        "income_from_continuing_operations", "income_from_cont_ops",
    ],
    "total_assets": ["ta", "assets_total"],
    "total_liabilities": ["tl", "liabilities_total"],
    "revenue": ["rev", "revenues", "sales", "net_sales"],
    "cogs": ["cost_of_goods_sold", "cost_of_sales", "cost_of_revenue"],
    "ar": ["accounts_receivable", "receivables", "trade_receivables",
           "accounts_receivable_net"],
    "ca": ["current_assets", "total_current_assets"],
    "ppe_net": ["net_ppe", "ppe", "property_plant_equipment_net",
                "net_property_plant_and_equipment"],
    "sga": ["sg_a", "selling_general_administrative",
            "selling_general_and_administrative"],
    "cl": ["current_liabilities", "total_current_liabilities"],
    "ltd": ["long_term_debt"],
    "dep": ["depreciation", "depreciation_expense"],
    "working_capital": [],
    "retained_earnings": [],
    "ebit": [],
    "market_value_equity": ["mve", "market_cap", "market_capitalization"],
    "book_value_equity": ["bve", "total_stockholders_equity",
                          "total_shareholders_equity"],
    "related_party_txn_total": ["related_party_transactions"],
    # Shared / Form 990 inputs
    "total_revenue": [],
    "total_expenses": [],
    "functional_program_expenses": ["program_service_expenses"],
    "total_functional_expenses": [],
    "cash_and_equivalents": [],
    "marketable_securities": [],
    "unrestricted_net_assets": [],
    "schedule_l_reported_amount": [],
    "has_schedule_l_flag": [],
    "voting_members_independent": [],
    "voting_members_total": [],
}
# officer_comp_by_person is intentionally absent: NPO-03 is held pending
# field-level verification (LOGIC.md v1.8).

_BOOLEAN_BASES = {"has_schedule_l_flag"}

ALIAS_TO_BASE: Dict[str, str] = {}
for _base, _aliases in _ALIASES.items():
    for _a in [_base] + _aliases:
        _n = normalize_name(_a)
        if ALIAS_TO_BASE.get(_n, _base) != _base:  # pragma: no cover
            raise RuntimeError(f"alias collision: {_n}")
        ALIAS_TO_BASE[_n] = _base

_SUFFIX_RE = re.compile(r"_t\d*$")


def resolve_key(name: Any) -> Optional[Tuple[str, str]]:
    """Return (canonical_base, explicit_suffix) or None if unrecognized."""
    n = normalize_name(name)
    if n in ALIAS_TO_BASE:
        return ALIAS_TO_BASE[n], ""
    m = _SUFFIX_RE.search(n)
    if m:
        stem = n[: m.start()]
        if stem in ALIAS_TO_BASE:
            return ALIAS_TO_BASE[stem], m.group(0)
    return None


# ----------------------------------------------------------------------------
# Output container
# ----------------------------------------------------------------------------

@dataclass
class StatementInput:
    entity_name: str
    filing_type: str                      # GAAP_3_STATEMENT | IRS_FORM_990
    periods: List[str]                    # latest first
    source_document: str
    extraction_method: str                # csv | xml | pdf_llm
    line_items: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    status: str = "OK"                    # OK | PARTIAL | INSUFFICIENT_DATA | AWAITING_CONFIRMATION
    missing_fields: List[str] = field(default_factory=list)
    input_validation_errors: List[Dict[str, str]] = field(default_factory=list)
    unmapped_fields: List[str] = field(default_factory=list)
    tax_year: Optional[str] = None        # <TaxYr> read from the XML header
    label_map_year: Optional[str] = None  # label map actually applied
    schedule_l_filed: Optional[bool] = None  # Form 990 XML only; None = not probed
    filing_notes: List[Dict[str, str]] = field(default_factory=list)  # level, message

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# ----------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------

def _err(stmt: StatementInput, field_: str, code: str, reason: str) -> None:
    stmt.input_validation_errors.append(
        {"field": str(field_), "code": code, "reason": reason}
    )


def parse_number(raw: Any) -> Tuple[Optional[Union[int, float]], Optional[str], Optional[str]]:
    """Return (value, error_code, reason). No scaling or rounding is applied."""
    if raw is None:
        return None, "NULL_INPUT", "empty value"
    if isinstance(raw, bool):
        return None, "NON_NUMERIC", "boolean is not numeric"
    if isinstance(raw, int):
        return raw, None, None
    if isinstance(raw, float):
        if not math.isfinite(raw):
            return None, "NON_NUMERIC", "non-finite number"
        return raw, None, None

    text = str(raw).strip()
    if text.lower() in {"", "-", "--", "na", "n/a", "nan", "null", "none", "nil"}:
        return None, "NULL_INPUT", "empty or null token"

    negative = False
    body = text
    if body.startswith("(") and body.endswith(")"):
        negative = True
        body = body[1:-1].strip()
    body = body.replace(",", "").replace("$", "").replace(" ", "").replace("\u00a0", "")
    if body.startswith("+"):
        body = body[1:]
    if "_" in body or (negative and body.startswith("-")):
        return None, "NON_NUMERIC", f"cannot parse {text!r}"
    try:
        dec = Decimal(body)
    except InvalidOperation:
        return None, "NON_NUMERIC", f"cannot parse {text!r}"
    if not dec.is_finite():
        return None, "NON_NUMERIC", f"non-finite value {text!r}"
    if negative:
        dec = -dec
    if re.fullmatch(r"[+-]?\d+", body):
        return int(dec), None, None
    return float(dec), None, None


def _parse_bool(raw: Any) -> Tuple[Optional[bool], Optional[str], Optional[str]]:
    if isinstance(raw, bool):
        return raw, None, None
    if raw is None or str(raw).strip() == "":
        return None, "NULL_INPUT", "empty value"
    t = str(raw).strip().lower()
    if t in {"true", "t", "yes", "y", "1", "x"}:
        return True, None, None
    if t in {"false", "f", "no", "n", "0"}:
        return False, None, None
    return None, "NON_NUMERIC", f"cannot parse boolean {raw!r}"


def _clean_page(raw: Any) -> Tuple[Optional[int], Optional[str]]:
    if raw is None or str(raw).strip() == "":
        return None, None
    if isinstance(raw, bool):
        return None, "page ignored: boolean"
    try:
        page = int(str(raw).strip())
    except ValueError:
        return None, f"page {raw!r} is not an integer; ignored"
    if page < 1:
        return None, f"page {page} is below 1; ignored"
    return page, None


def _clean_text(raw: Any) -> Optional[str]:
    if raw is None:
        return None
    text = str(raw).strip()
    return text or None


def _make_item(value: Any, unit: Optional[str], page: Optional[int],
               section: Optional[str], confirmed: bool, raw_text: Any,
               period: Optional[str] = None) -> Dict[str, Any]:
    return {
        "value": value,
        "unit": unit,
        "page": page,
        "section": section,
        "human_confirmed": confirmed,
        "raw_text": None if raw_text is None else str(raw_text),
        "period": period,
    }


def _period_suffix_map(periods: List[str]) -> Dict[str, str]:
    ordered = sorted(set(periods), reverse=True)
    return {p: ("_t" if i == 0 else f"_t{i}") for i, p in enumerate(ordered)}


def _finalize(stmt: StatementInput) -> StatementInput:
    if not stmt.line_items:
        stmt.status = "INSUFFICIENT_DATA"
    elif stmt.missing_fields:
        stmt.status = "PARTIAL"
    else:
        stmt.status = "OK"
    return stmt


# ----------------------------------------------------------------------------
# CSV
# ----------------------------------------------------------------------------

_ITEM_COLS = ("line_item", "item", "account", "label", "metric")
_VALUE_COLS = ("value", "amount")
_PERIOD_COLS = ("period", "fiscal_year", "year", "fy", "fiscal_period")
_ENTITY_COLS = ("entity_name", "entity", "company", "company_name",
                "organization", "organization_name")
_META_COLS = set(_ITEM_COLS + _VALUE_COLS + _PERIOD_COLS + _ENTITY_COLS +
                 ("unit", "units", "page", "section"))

_Entry = Tuple[Optional[str], str, Any, Optional[str], Any, Optional[str]]


def parse_csv(file_path: str, source_document: str,
              entity_name: Optional[str] = None,
              filing_type: str = "GAAP_3_STATEMENT") -> StatementInput:
    """
    Parse a CSV of statement line items.

    Supported layouts (headers are alias-normalized):
      * long: columns line_item|item|account|label|metric and value|amount,
              optional period, unit, page, section
      * wide: one row per period (optional period column); other columns are
              line items; optional unit, page, section apply to the whole row
    """
    stmt = StatementInput(
        entity_name=entity_name or "UNKNOWN",
        filing_type=filing_type,
        periods=[],
        source_document=str(source_document),
        extraction_method="csv",
    )
    if filing_type not in _FILING_TYPES:
        _err(stmt, "filing_type", "PRECONDITION_FAILED",
             f"unsupported filing_type {filing_type!r}")
        stmt.status = "INSUFFICIENT_DATA"
        return stmt

    try:
        with open(file_path, newline="", encoding="utf-8-sig") as fh:
            reader = csv.DictReader(fh)
            raw_headers = list(reader.fieldnames or [])
            raw_rows = list(reader)
    except (OSError, UnicodeDecodeError, csv.Error) as exc:
        _err(stmt, "file", "PRECONDITION_FAILED", f"cannot read CSV: {exc}")
        stmt.status = "INSUFFICIENT_DATA"
        return stmt

    if not raw_headers:
        _err(stmt, "file", "PRECONDITION_FAILED", "CSV has no header row")
        stmt.status = "INSUFFICIENT_DATA"
        return stmt

    norm_headers = [normalize_name(h) for h in raw_headers]
    if len(set(norm_headers)) != len(norm_headers):
        _err(stmt, "headers", "PRECONDITION_FAILED",
             "duplicate headers after normalisation; later columns win")

    rows: List[Dict[str, str]] = []
    for r in raw_rows:
        row = {normalize_name(k): ("" if v is None else str(v))
               for k, v in r.items() if k is not None}
        if any(v.strip() for v in row.values()):
            rows.append(row)

    if not entity_name:
        for row in rows:
            hit = next((row[c].strip() for c in _ENTITY_COLS
                        if row.get(c, "").strip()), None)
            if hit:
                stmt.entity_name = hit
                break

    headset = set(norm_headers)
    item_col = next((c for c in _ITEM_COLS if c in headset), None)
    value_col = next((c for c in _VALUE_COLS if c in headset), None)
    period_col = next((c for c in _PERIOD_COLS if c in headset), None)
    unit_col = next((c for c in ("unit", "units") if c in headset), None)
    entries: List[_Entry] = []

    if item_col and value_col:  # long layout
        for row in rows:
            name = row.get(item_col, "").strip()
            if not name:
                continue
            entries.append((
                _clean_text(row.get(period_col)) if period_col else None,
                name,
                row.get(value_col, ""),
                _clean_text(row.get(unit_col)) if unit_col else None,
                row.get("page"),
                _clean_text(row.get("section")),
            ))
    else:  # wide layout
        if period_col is None and len(rows) > 1:
            _err(stmt, "layout", "PRECONDITION_FAILED",
                 "multiple rows without a period column; period assignment is ambiguous")
            stmt.status = "INSUFFICIENT_DATA"
            return stmt
        item_headers = [h for h in dict.fromkeys(norm_headers) if h not in _META_COLS]
        for row in rows:
            period = _clean_text(row.get(period_col)) if period_col else None
            unit = _clean_text(row.get(unit_col)) if unit_col else None
            for header in item_headers:
                entries.append((period, header, row.get(header, ""), unit,
                                row.get("page"), _clean_text(row.get("section"))))

    _ingest_entries(stmt, entries, confirmed=True)
    return _finalize(stmt)


def _ingest_entries(stmt: StatementInput, entries: List[_Entry], confirmed: bool) -> None:
    periods = sorted({e[0] for e in entries if e[0]}, reverse=True)
    stmt.periods = periods
    suffix_map = _period_suffix_map(periods) if periods else {}
    seen: Dict[str, Tuple[bool, Any, Any]] = {}   # key -> (parsed_ok, value, raw)
    refused: set = set()

    def _same_value(a: Any, b: Any) -> bool:
        if isinstance(a, bool) or isinstance(b, bool):
            return isinstance(a, bool) and isinstance(b, bool) and a == b
        return a == b

    for period, name, raw, unit, page_raw, section in entries:
        resolved = resolve_key(name)
        if resolved is None:
            if name not in stmt.unmapped_fields:
                stmt.unmapped_fields.append(name)
            continue
        base, explicit = resolved
        key = base + (explicit or suffix_map.get(period or "", ""))

        if key in refused:
            _err(stmt, key, "PRECONDITION_FAILED",
                 "duplicate entry for a refused field; ignored")
            continue

        value, code, reason = (_parse_bool(raw) if base in _BOOLEAN_BASES
                               else parse_number(raw))
        if key in seen:
            prev_ok, prev_value, prev_raw = seen[key]
            if str(prev_raw) == str(raw) or (prev_ok and code is None
                                             and _same_value(prev_value, value)):
                _err(stmt, key, "DOMAIN_WARNING",
                     f"duplicate entry with the same value ({raw!r}); first kept")
                continue
            # Conflicting duplicates are never silently resolved: refuse the field
            # so the engine blocks on it instead of computing from one value.
            stmt.line_items.pop(key, None)
            if key not in stmt.missing_fields:
                stmt.missing_fields.append(key)
            _err(stmt, key, "PRECONDITION_FAILED",
                 f"conflicting duplicate entries ({prev_raw!r} vs {raw!r}); field refused")
            refused.add(key)
            continue

        seen[key] = (code is None, value, raw)
        if code:
            _err(stmt, key, code, reason or "invalid value")
            if key not in stmt.missing_fields:
                stmt.missing_fields.append(key)
            continue

        page, page_warning = _clean_page(page_raw)
        if page_warning:
            _err(stmt, key, "DOMAIN_WARNING", page_warning)

        stmt.line_items[key] = _make_item(
            value, _clean_text(unit), page, _clean_text(section),
            confirmed, raw, period)


# ----------------------------------------------------------------------------
# IRS Form 990 XML
# ----------------------------------------------------------------------------

_YEAR_FILE_RE = re.compile(r"form990_label_map\.(\d{4})\.json")


def _map_source(path: str, year_key: str) -> str:
    """Path to the config file for year_key. A directory is read as one file per
    year (config/form990_label_map.<YYYY>.json); a plain file holds all years."""
    if path and os.path.isdir(path):
        return os.path.join(path, f"form990_label_map.{year_key}.json") if year_key else ""
    return path


def _load_year_config(path: str, year_key: str) -> Tuple[Optional[Dict[str, Any]], str]:
    source = _map_source(path, year_key)
    if not source or not os.path.isfile(source):
        return None, f"mapping config not found: {path!r} (year {year_key!r})"
    try:
        with open(source, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        return None, f"mapping config unreadable: {source!r}: {exc}"
    if not isinstance(data, dict) or year_key not in data:
        return None, f"form_year {year_key!r} not present in mapping config"
    section = data[year_key]
    if (not isinstance(section, dict) or not isinstance(section.get("fields"), dict)
            or not section["fields"]):
        return None, f"mapping for form_year {year_key!r} has no 'fields' object"
    return section, ""


def _available_map_years(mapping_config_path: str) -> List[str]:
    """Years with a label map: .json filenames in a directory, or year entries
    that actually carry a non-empty 'fields' object in a single config file."""
    if mapping_config_path and os.path.isdir(mapping_config_path):
        years = []
        for name in os.listdir(mapping_config_path):
            m = _YEAR_FILE_RE.fullmatch(name)
            if m:
                years.append(m.group(1))
        return sorted(years)
    try:
        with open(mapping_config_path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError, TypeError):
        return []
    if not isinstance(data, dict):
        return []
    return sorted(k for k, v in data.items()
                  if isinstance(v, dict) and isinstance(v.get("fields"), dict) and v["fields"])


def _local_name(tag: Any) -> str:
    return str(tag).rsplit("}", 1)[-1]


def _tax_year_of(root: ET.Element) -> str:
    """Read <ReturnHeader>/<TaxYr> from the XML itself; '' when absent or malformed.
    Matches on local names so the probe does not depend on the label map."""
    for header in root:
        if _local_name(header.tag) != "ReturnHeader":
            continue
        for node in header.iter():
            if _local_name(node.tag) == "TaxYr":
                text = (node.text or "").strip()
                if re.fullmatch(r"[0-9]{4}", text):
                    return text
    return ""


def _has_schedule_l(root: ET.Element) -> bool:
    """True when <ReturnData>/<IRS990ScheduleL> exists anywhere in the return."""
    return any(_local_name(node.tag) == "IRS990ScheduleL" for node in root.iter())


def parse_form990_xml(file_path: str, form_year: Optional[Union[int, str]] = None,
                      mapping_config_path: str = DEFAULT_MAPPING_PATH) -> StatementInput:
    """
    Read IRS Form 990 XML using the form_year-keyed mapping config.

    form_year may be omitted (or passed as None / "auto"): the year is then read
    from <ReturnHeader>/<TaxYr> in the XML, so users do not pick a label map by
    hand. When the detected year has no entry in the mapping config, the nearest
    lower mapped year is used (never a higher one) and a warning is recorded in
    filing_notes; with no lower map the result is INSUFFICIENT_DATA and
    missing_fields == ["form_year_config"], as before. Nothing is guessed.

    Optional field-spec extensions (ignored when absent):
      * "xpath_aggregate": [xpath, ...]  -> value is the sum of those elements.
        Elements absent from the XML are skipped; if none is present the field
        is missing as usual; a present but non-numeric element refuses the
        whole field (no partial total is ever reported).
      * "schedule_l_fields": true        -> marks a key that belongs to
        Schedule L. When <IRS990ScheduleL> is absent from the XML the key is
        NOT listed in missing_fields; the schedule was simply not filed.

    Schedule L state is written to schedule_l_filed (True/False) and, when the
    schedule is absent, to filing_notes plus a SCHEDULE_NOT_FILED validation
    note on each Schedule L key. It never counts as a missing field.
    """
    auto = form_year is None or str(form_year).strip().lower() == "auto"
    year_key = "" if auto else str(form_year).strip()
    stmt = StatementInput(
        entity_name="UNKNOWN",
        filing_type="IRS_FORM_990",
        periods=[year_key] if year_key else [],
        source_document=os.path.basename(str(file_path)),
        extraction_method="xml",
    )

    try:
        root = (_SafeET or ET).parse(file_path).getroot()
    except Exception as exc:  # parse errors, forbidden entities, I/O
        _err(stmt, "file", "PRECONDITION_FAILED", f"cannot parse XML: {exc}")
        stmt.status = "INSUFFICIENT_DATA"
        return stmt

    if auto:
        detected = _tax_year_of(root)
        if not detected:
            stmt.status = "INSUFFICIENT_DATA"
            stmt.missing_fields = ["form_year_config"]
            _err(stmt, "form_year_config", "PRECONDITION_FAILED",
                 "form_year not supplied and <TaxYr> not found in the XML header")
            return stmt
        year_key = detected
        stmt.periods = [year_key]

    stmt.tax_year = year_key or None   # kept even when the map lookup refuses the year

    # --- Resolve which label-map year to apply ------------------------------
    map_year = year_key
    section, reason = _load_year_config(mapping_config_path, year_key)
    if section is None and year_key.isdigit():
        available = _available_map_years(mapping_config_path)
        lower = [y for y in available if y.isdigit() and int(y) < int(year_key)]
        if available:
            if int(year_key) > int(available[-1]):
                map_year = available[-1]          # newer than every shipped map
            elif lower:
                map_year = lower[-1]              # nearest lower map
            else:
                map_year = year_key               # older than every shipped map: refuse
            if map_year != year_key:
                if int(year_key) > int(available[-1]):
                    stmt.filing_notes.append({"level": "warning", "message": (
                        f"Tax year {year_key} is newer than every shipped label map "
                        f"({', '.join(available)}). The newest map ({map_year}) was "
                        "applied as a placeholder; field names and definitions may "
                        "differ from the filed form.")})
                else:
                    stmt.filing_notes.append({"level": "warning", "message": (
                        f"Tax year {year_key} has no shipped label map "
                        f"({', '.join(available)}); the nearest lower map ({map_year}) "
                        "was applied. Field names and definitions may differ from "
                        "the filed form.")})
                section, reason = _load_year_config(mapping_config_path, map_year)
    if section is None:
        stmt.status = "INSUFFICIENT_DATA"
        stmt.missing_fields = ["form_year_config"]
        _err(stmt, "form_year_config", "PRECONDITION_FAILED", reason)
        return stmt
    stmt.label_map_year = map_year

    ns = section.get("namespaces", {})
    if not isinstance(ns, dict):
        ns = {}

    def find(xpath: Any) -> Tuple[Optional[ET.Element], Optional[str]]:
        if not isinstance(xpath, str) or not xpath.strip():
            return None, "xpath missing or not a string"
        if xpath.startswith("/"):
            return None, "xpath must be relative to the root element"
        try:
            return root.find(xpath, ns), None
        except (SyntaxError, KeyError, ValueError) as exc:
            return None, f"invalid xpath: {exc}"

    def aggregate(paths: List[Any]) -> Tuple[Any, Optional[str], Optional[str], Optional[str]]:
        """Sum the listed xpaths. Returns (value, raw_text, error_code, error_reason).
        Absent elements are skipped; if none is present the field is missing; a
        present non-numeric element refuses the whole field so that a partial
        total is never reported."""
        total: Optional[Union[int, float]] = None
        parts: List[str] = []
        problems: List[str] = []
        problem_codes: List[str] = []
        for xp in paths:
            el, problem = find(xp)
            if problem:
                problems.append(f"{xp}: {problem}")
                problem_codes.append("PRECONDITION_FAILED")
                continue
            if el is None:
                continue  # optional component absent from this filing
            value, code, why = parse_number(el.text)
            if code:
                problems.append(f"{xp}: {why or 'invalid value'}")
                problem_codes.append(code)
                continue
            total = value if total is None else total + value
            parts.append(f"{(el.text or '').strip()} = {xp}")
        if problems:
            if "PRECONDITION_FAILED" in problem_codes:
                err_code = "PRECONDITION_FAILED"
            elif all(c == "NULL_INPUT" for c in problem_codes):
                err_code = "NULL_INPUT"
            else:
                err_code = "NON_NUMERIC"
            return None, None, err_code, "; ".join(problems)
        if total is None:
            return None, None, "NULL_INPUT", (
                "none of the aggregated elements is present in this XML")
        return total, " + ".join(parts), None, None

    # --- Schedule L presence (NPO-04) ---------------------------------------
    schedule_l_keys = {raw for raw, spec in section["fields"].items()
                       if isinstance(spec, dict) and spec.get("schedule_l_fields")}
    stmt.schedule_l_filed = _has_schedule_l(root)
    if schedule_l_keys and not stmt.schedule_l_filed:
        stmt.filing_notes.append({"level": "info", "message": (
            "Not filed in this XML: IRS Form 990 Schedule L (Transactions With "
            "Interested Persons) is absent from this return. That is expected when "
            "the organization reports no interested-person transactions.")})
        for raw_key in sorted(schedule_l_keys):
            resolved = resolve_key(raw_key)
            key = (resolved[0] + resolved[1]) if resolved else raw_key
            _err(stmt, key, "SCHEDULE_NOT_FILED",
                 "Not filed in this XML: IRS990ScheduleL is absent from the return")

    name_xpath = section.get("entity_name_xpath")
    if name_xpath:
        el, _ = find(name_xpath)
        if el is not None and (el.text or "").strip():
            stmt.entity_name = el.text.strip()

    for raw_key, spec in section["fields"].items():
        resolved = resolve_key(raw_key)
        if resolved is None:
            stmt.unmapped_fields.append(str(raw_key))
            _err(stmt, str(raw_key), "PRECONDITION_FAILED",
                 "config key is not a recognized canonical key")
            continue
        key = resolved[0] + resolved[1]
        base = resolved[0]

        if not isinstance(spec, dict):
            _err(stmt, key, "PRECONDITION_FAILED", "field spec must be an object")
            stmt.missing_fields.append(key)
            continue

        # Schedule L is absent: the field is not missing, the schedule was not filed.
        if raw_key in schedule_l_keys and not stmt.schedule_l_filed:
            continue

        unit = _clean_text(spec.get("unit"))
        sec = _clean_text(spec.get("section"))
        page, page_warning = _clean_page(spec.get("page"))

        aggregate_paths = spec.get("xpath_aggregate")
        if isinstance(aggregate_paths, list) and aggregate_paths:
            value, text, code, why = aggregate(aggregate_paths)
            if code:
                _err(stmt, key, code, why or "invalid value")
                stmt.missing_fields.append(key)
                continue
        else:
            el, problem = find(spec.get("xpath"))
            if problem:
                _err(stmt, key, "PRECONDITION_FAILED", problem)
                stmt.missing_fields.append(key)
                continue
            if el is None:
                _err(stmt, key, "NULL_INPUT", "element not found at configured xpath")
                stmt.missing_fields.append(key)
                continue

            text = el.text
            value, code, why = (_parse_bool(text) if base in _BOOLEAN_BASES
                                else parse_number(text))
            if code:
                _err(stmt, key, code, why or "invalid value")
                stmt.missing_fields.append(key)
                continue

        if page_warning:
            _err(stmt, key, "DOMAIN_WARNING", page_warning)

        stmt.line_items[key] = _make_item(
            value, unit, page, sec, True, text, year_key)

    return _finalize(stmt)


# ----------------------------------------------------------------------------
# PDF / LLM extraction wrapper
# ----------------------------------------------------------------------------

def wrap_pdf_llm_extraction(raw_json_dict: Dict[str, Any],
                            source_document: str) -> StatementInput:
    """
    Validate LLM-extracted JSON and force human_confirmed=False on every item,
    whatever the LLM claimed, so downstream math stays blocked until a human
    approves each field.

    Expected shape:
      {"entity_name": str, "filing_type": "GAAP_3_STATEMENT"|"IRS_FORM_990",
       "periods": [..],
       "line_items": {"<key>": {"value": .., "unit": .., "page": .., "section": ..}}}
    """
    stmt = StatementInput(
        entity_name="UNKNOWN",
        filing_type="UNKNOWN",
        periods=[],
        source_document=str(source_document),
        extraction_method="pdf_llm",
    )
    if not isinstance(raw_json_dict, dict):
        _err(stmt, "payload", "PRECONDITION_FAILED", "LLM output is not a JSON object")
        stmt.status = "INSUFFICIENT_DATA"
        return stmt

    name = raw_json_dict.get("entity_name")
    if isinstance(name, str) and name.strip():
        stmt.entity_name = name.strip()
    else:
        _err(stmt, "entity_name", "DOMAIN_WARNING", "entity_name missing or not a string")

    ftype = raw_json_dict.get("filing_type")
    if ftype in _FILING_TYPES:
        stmt.filing_type = ftype
    else:
        _err(stmt, "filing_type", "PRECONDITION_FAILED",
             f"filing_type {ftype!r} not in {_FILING_TYPES}")

    periods = raw_json_dict.get("periods")
    if isinstance(periods, list):
        stmt.periods = sorted({str(p).strip() for p in periods
                               if p is not None and str(p).strip()}, reverse=True)
    else:
        _err(stmt, "periods", "DOMAIN_WARNING", "periods missing or not a list")

    items = raw_json_dict.get("line_items")
    if not isinstance(items, dict) or not items:
        _err(stmt, "line_items", "PRECONDITION_FAILED",
             "line_items missing, empty, or not an object")
        stmt.status = "INSUFFICIENT_DATA"
        return stmt

    for raw_key, spec in items.items():
        resolved = resolve_key(raw_key)
        if resolved is None:
            stmt.unmapped_fields.append(str(raw_key))
            continue
        base, suffix = resolved
        key = base + suffix
        if key in stmt.line_items:
            _err(stmt, key, "PRECONDITION_FAILED",
                 "duplicate canonical key; first value kept")
            continue

        if isinstance(spec, dict):
            raw_value, unit = spec.get("value"), spec.get("unit")
            page_raw, section = spec.get("page"), spec.get("section")
            if spec.get("human_confirmed") is True:
                _err(stmt, key, "DOMAIN_WARNING",
                     "LLM-supplied human_confirmed ignored; forced to False")
        else:
            raw_value, unit, page_raw, section = spec, None, None, None

        value, code, reason = (_parse_bool(raw_value) if base in _BOOLEAN_BASES
                               else parse_number(raw_value))
        if code:
            _err(stmt, key, code, reason or "invalid value")
            stmt.missing_fields.append(key)
            continue

        page, page_warning = _clean_page(page_raw)
        if page_warning:
            _err(stmt, key, "DOMAIN_WARNING", page_warning)
        if page is None:
            _err(stmt, key, "DOMAIN_WARNING",
                 "no valid page reference; evidence gate will block publication")

        stmt.line_items[key] = _make_item(
            value, _clean_text(unit), page, _clean_text(section),
            False, raw_value)

    stmt.status = "AWAITING_CONFIRMATION" if stmt.line_items else "INSUFFICIENT_DATA"
    return stmt


# ----------------------------------------------------------------------------
# Smoke test (inline sample data; element names below are ILLUSTRATIVE only)
# ----------------------------------------------------------------------------

def _smoke_test() -> int:
    csv_text = (
        "line_item,value,period,unit,page,section\n"
        'Net Income,"1,200,000",2025,USD,5,Income Statement\n'
        "CFO,(350000),2025,USD,7,Statement of Cash Flows\n"
        'Total Assets,"10,000,000.50",2025,USD,3,Balance Sheet\n'
        "Net Income,900000,2024,USD,5,Income Statement\n"
        "Mystery Metric,5,2025,USD,1,Notes\n"
    )
    xml_text = (
        '<Return xmlns="http://www.irs.gov/efile">'
        "<ReturnHeader><Filer><BusinessName>"
        "<BusinessNameLine1Txt>Example Clinic Foundation</BusinessNameLine1Txt>"
        "</BusinessName></Filer></ReturnHeader>"
        "<ReturnData><IRS990>"
        "<TotalRevenueAmt>5000000</TotalRevenueAmt>"
        "<TotalExpensesAmt>4800000</TotalExpensesAmt>"
        "</IRS990></ReturnData></Return>"
    )
    xml_auto = (
        '<Return xmlns="http://www.irs.gov/efile">'
        "<ReturnHeader><TaxYr>2023</TaxYr><Filer><BusinessName>"
        "<BusinessNameLine1Txt>Example Clinic Foundation</BusinessNameLine1Txt>"
        "</BusinessName></Filer></ReturnHeader>"
        "<ReturnData><IRS990>"
        "<TotalRevenueAmt>5000000</TotalRevenueAmt>"
        "<TotalExpensesAmt>4800000</TotalExpensesAmt>"
        "<CashNonInterestBearingGrp><EOYAmt>100</EOYAmt></CashNonInterestBearingGrp>"
        "<SavingsAndTempCashInvstGrp><EOYAmt>150</EOYAmt></SavingsAndTempCashInvstGrp>"
        "</IRS990></ReturnData></Return>"
    )
    xml_newer = xml_auto.replace("<TaxYr>2023</TaxYr>", "<TaxYr>2026</TaxYr>")
    config = {
        "2023": {
            "namespaces": {"irs": "http://www.irs.gov/efile"},
            "entity_name_xpath":
                "irs:ReturnHeader/irs:Filer/irs:BusinessName/irs:BusinessNameLine1Txt",
            "fields": {
                "total_revenue": {"xpath": "irs:ReturnData/irs:IRS990/irs:TotalRevenueAmt",
                                  "unit": "USD", "page": 1, "section": "Part I"},
                "total_expenses": {"xpath": "irs:ReturnData/irs:IRS990/irs:TotalExpensesAmt",
                                   "unit": "USD", "page": 1, "section": "Part I"},
                "cash_and_equivalents": {
                    "xpath": "irs:ReturnData/irs:IRS990/irs:NoSuchElement",
                    "xpath_aggregate": [
                        "irs:ReturnData/irs:IRS990/irs:CashNonInterestBearingGrp/irs:EOYAmt",
                        "irs:ReturnData/irs:IRS990/irs:SavingsAndTempCashInvstGrp/irs:EOYAmt",
                    ],
                    "unit": "USD", "page": 11, "section": "Part X"},
                "schedule_l_reported_amount": {
                    "xpath": None, "schedule_l_fields": True,
                    "unit": "USD", "page": None, "section": "Schedule L"},
            },
        }
    }
    llm_payload = {
        "entity_name": "Example Manufacturing Co.",
        "filing_type": "GAAP_3_STATEMENT",
        "periods": ["2025", "2024"],
        "line_items": {
            "total_assets": {"value": "10,000,000", "unit": "USD", "page": 3,
                             "section": "Balance Sheet", "human_confirmed": True},
            "revenue_t": {"value": 8000000, "unit": "USD", "page": 4,
                          "section": "Income Statement"},
            "operating_cash_flow": {"value": "abc", "page": 7},
            "bogus_metric": {"value": 1},
        },
    }

    with tempfile.TemporaryDirectory() as tmp:
        csv_path = os.path.join(tmp, "sample.csv")
        xml_path = os.path.join(tmp, "sample990.xml")
        cfg_path = os.path.join(tmp, "form_990_mappings.json")
        auto_path = os.path.join(tmp, "auto990.xml")
        newer_path = os.path.join(tmp, "newer990.xml")
        one_path = os.path.join(tmp, "one990.xml")
        bad_path = os.path.join(tmp, "bad990.xml")
        with open(csv_path, "w", encoding="utf-8") as fh:
            fh.write(csv_text)
        with open(xml_path, "w", encoding="utf-8") as fh:
            fh.write(xml_text)
        with open(auto_path, "w", encoding="utf-8") as fh:
            fh.write(xml_auto)
        with open(newer_path, "w", encoding="utf-8") as fh:
            fh.write(xml_newer)
        with open(one_path, "w", encoding="utf-8") as fh:
            fh.write(xml_auto.replace(
                "<SavingsAndTempCashInvstGrp><EOYAmt>150</EOYAmt></SavingsAndTempCashInvstGrp>", ""))
        with open(bad_path, "w", encoding="utf-8") as fh:
            fh.write(xml_auto.replace("<EOYAmt>150</EOYAmt>", "<EOYAmt>abc</EOYAmt>"))
        with open(cfg_path, "w", encoding="utf-8") as fh:
            json.dump(config, fh)

        # CSV
        s = parse_csv(csv_path, "sample.csv", entity_name="Example Co.")
        li = s.line_items
        assert s.periods == ["2025", "2024"], s.periods
        assert li["operating_cash_flow_t"]["value"] == -350000
        assert li["total_assets_t"]["value"] == 10000000.5
        assert li["total_assets_t"]["raw_text"] == "10,000,000.50"
        assert li["net_income_t1"]["value"] == 900000
        assert all(v["human_confirmed"] is True for v in li.values())
        assert "Mystery Metric" in s.unmapped_fields
        print("CSV:", json.dumps(s.to_dict(), indent=2)[:600], "...\n")

        # Form 990 XML, config present
        x = parse_form990_xml(xml_path, 2023, cfg_path)
        assert x.entity_name == "Example Clinic Foundation"
        assert x.line_items["total_revenue"]["value"] == 5000000
        assert x.missing_fields == ["cash_and_equivalents"], x.missing_fields
        assert x.status == "PARTIAL"

        # Form 990 XML, form_year absent from config
        y = parse_form990_xml(xml_path, 1999, cfg_path)
        assert y.missing_fields == ["form_year_config"] and not y.line_items
        assert y.status == "INSUFFICIENT_DATA"

        # Form 990 XML, config file absent
        z = parse_form990_xml(xml_path, 2023, os.path.join(tmp, "nope.json"))
        assert z.missing_fields == ["form_year_config"] and not z.line_items
        print("990 (config ok):", x.status, "| missing:", x.missing_fields)
        print("990 (bad year): ", y.status, "|", y.missing_fields)
        print("990 (no config):", z.status, "|", z.missing_fields, "\n")

        # Auto-detected TaxYr, cash aggregation, Schedule L absent ("Not filed")
        a = parse_form990_xml(auto_path, None, cfg_path)
        assert a.tax_year == "2023" and a.label_map_year == "2023", (a.tax_year, a.label_map_year)
        assert a.line_items["cash_and_equivalents"]["value"] == 250
        assert a.missing_fields == [], a.missing_fields
        assert a.schedule_l_filed is False
        assert any("Not filed in this XML" in n["message"] for n in a.filing_notes)
        assert any(e["code"] == "SCHEDULE_NOT_FILED" for e in a.input_validation_errors)

        # One aggregation component absent -> the other is still read
        o = parse_form990_xml(one_path, "auto", cfg_path)
        assert o.line_items["cash_and_equivalents"]["value"] == 100

        # A present but non-numeric component refuses the whole field
        b = parse_form990_xml(bad_path, None, cfg_path)
        assert "cash_and_equivalents" in b.missing_fields
        assert "cash_and_equivalents" not in b.line_items
        assert any(e["code"] == "NON_NUMERIC" and e["field"] == "cash_and_equivalents"
                   for e in b.input_validation_errors)

        # Detected year newer than every shipped map -> newest map fallback + warning
        n = parse_form990_xml(newer_path, None, cfg_path)
        assert n.tax_year == "2026" and n.label_map_year == "2023", (n.tax_year, n.label_map_year)
        assert any(note["level"] == "warning" for note in n.filing_notes)
        assert n.line_items["cash_and_equivalents"]["value"] == 250
        print("990 (auto):      ", a.status, "| tax_year:", a.tax_year,
              "| cash:", a.line_items["cash_and_equivalents"]["value"],
              "| Schedule L filed:", a.schedule_l_filed)
        print("990 (fallback):  ", n.tax_year, "-> map", n.label_map_year, "|", n.filing_notes[0]["message"])

        # PDF / LLM wrapper
        p = wrap_pdf_llm_extraction(llm_payload, "scan.pdf")
        assert p.status == "AWAITING_CONFIRMATION"
        assert p.line_items and all(v["human_confirmed"] is False
                                    for v in p.line_items.values())
        assert "bogus_metric" in p.unmapped_fields
        assert "operating_cash_flow" in p.missing_fields
        assert any(e["code"] == "NON_NUMERIC" for e in p.input_validation_errors)
        print("PDF/LLM:", p.status, "| items:", sorted(p.line_items),
              "| missing:", p.missing_fields)

    print("\nSMOKE TEST PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(_smoke_test())