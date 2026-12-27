"""
app.py: newsroom workbench for the RJI forensic accounting lead-generator.

Run from the project root:   streamlit run app.py
Assumes Streamlit >= 1.31 (bordered containers, st.toggle, st.rerun).

Wiring
------
parser.py : parse_csv / parse_form990_xml / wrap_pdf_llm_extraction -> StatementInput
engine.py : evaluate(statement, EngineOptions) -> findings dict (LOGIC.md v1.8 + v1.9 patches)
config/   : form990_label_map.<year>.json (xpaths are null until verified, so Form 990 XML
            reports fields as missing by design)

Gates preserved
---------------
* engine.evaluate() is never called while any line item has human_confirmed != True
  (or the parser status is AWAITING_CONFIRMATION). Story Desk shows a block notice instead.
* The app computes nothing. It displays what engine.py returns.
* Null severity is shown as "Unscored / Held". UNVERIFIED_HOLD, INSUFFICIENT_DATA and
  AWAITING_CONFIRMATION items are never presented as leads.
* HELD / DISABLED / NON_EXECUTABLE components (NPO-03 compensation, DEPI, Z') stay visible
  on their cards with their reasons.
* One non-fraud disclaimer sits in the desk header.
"""

from __future__ import annotations

import html
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd
import streamlit as st

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

st.set_page_config(page_title="Forensic Red-Flag Desk", page_icon="🔎", layout="wide",
                   initial_sidebar_state="expanded")

try:
    import parser as rji_parser  # local parser.py
    import engine as rji_engine  # local engine.py
except Exception as _exc:  # pragma: no cover
    st.error(f"Could not import parser.py / engine.py from {BASE_DIR}: {_exc}")
    st.stop()

FIXTURES_DIR = BASE_DIR / "fixtures"
CONFIG_DIR = BASE_DIR / "config"
MAX_UPLOAD_BYTES = 20_000_000
_BOOL_BASES = {"has_schedule_l_flag"}
FLAG_STATUSES = {"DIVERGENCE_FLAG", "POTENTIAL_ANOMALY", "POLICY_SHIFT"}
INACTIVE = {"DISABLED", "HELD", "NON_EXECUTABLE"}
BLOCKING_CODES = {"NULL_INPUT", "NON_NUMERIC", "ZERO_DENOMINATOR", "NEGATIVE_DENOMINATOR",
                  "PRECONDITION_FAILED"}

DISCLAIMER = (
    "Leads for further reporting, not conclusions. This tool surfaces forensic-accounting "
    "anomalies; it does not establish fraud, misconduct, or any legal finding. Check every "
    "flag against the source document and seek the organization's comment before publication."
)

# ----------------------------------------------------------------------------
# Small helpers
# ----------------------------------------------------------------------------

def _label_map_path(year: str) -> str:
    return str(CONFIG_DIR / f"form990_label_map.{year}.json")


def _list_fixtures() -> List[str]:
    if not FIXTURES_DIR.is_dir():
        return []
    return sorted(p.name for p in FIXTURES_DIR.iterdir()
                  if p.is_file() and p.name.startswith("sample_")
                  and p.suffix.lower() in {".csv", ".xml", ".json"})


def _slug(text: Any) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", str(text or "statement"))[:40].strip("_") or "statement"


def _fmt(x: Any) -> str:
    if x is None:
        return "None"
    if isinstance(x, bool):
        return str(x)
    if isinstance(x, int):
        return f"{x:,}"
    if isinstance(x, float):
        if x != x:
            return "NaN"
        return f"{x:,.2f}" if abs(x) >= 1000 else f"{x:.4f}"
    return str(x)


def _s(x: Any) -> str:
    if x is None:
        return ""
    try:
        if pd.isna(x):
            return ""
    except (TypeError, ValueError):
        pass
    return str(x).strip()


def _value_text(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    return "" if v is None else str(v)


def _parse_bool_text(text: str):
    t = text.strip().lower()
    if t in {"true", "t", "yes", "y", "1"}:
        return True, None
    if t in {"false", "f", "no", "n", "0"}:
        return False, None
    return None, f"cannot read {text!r} as true/false"


def _page_ok(p: Any) -> bool:
    return isinstance(p, int) and not isinstance(p, bool) and p >= 1


def _unconfirmed(stmt: Dict[str, Any]) -> List[str]:
    items = stmt.get("line_items") or {}
    return [k for k, v in items.items() if not isinstance(v, dict) or v.get("human_confirmed") is not True]


def _missing_pages(stmt: Dict[str, Any]) -> List[str]:
    items = stmt.get("line_items") or {}
    return [k for k, v in items.items() if not isinstance(v, dict) or not _page_ok(v.get("page"))]


def _short_list(values: List[Any], n: int = 6) -> str:
    vals = [str(v) for v in values]
    shown = ", ".join(f"`{v}`" for v in vals[:n])
    return shown + (f" … (+{len(vals) - n} more)" if len(vals) > n else "")


def _dedup(seq: List[Any]) -> List[Any]:
    out: List[Any] = []
    for x in seq:
        if x not in out:
            out.append(x)
    return out


# ----------------------------------------------------------------------------
# Parsing
# ----------------------------------------------------------------------------

AUTO_YEAR = "Auto-detect from XML"


def _parse_path(path: str, display_name: str, ext: str, form_year: Optional[str],
                csv_filing_type: str) -> Dict[str, Any]:
    ext = ext.lower()
    if ext == ".csv":
        stmt = rji_parser.parse_csv(path, display_name, filing_type=csv_filing_type)
    elif ext == ".xml":
        year_arg = None if form_year in (None, "", AUTO_YEAR) else form_year
        stmt = rji_parser.parse_form990_xml(path, year_arg, str(CONFIG_DIR))
    elif ext == ".json":
        with open(path, encoding="utf-8-sig") as fh:
            raw = json.load(fh)
        stmt = rji_parser.wrap_pdf_llm_extraction(raw, display_name)
    else:
        raise ValueError(f"unsupported file type {ext!r}")
    d = stmt.to_dict()
    d["source_document"] = display_name
    return d


def _load_upload(upload, form_year: Optional[str], csv_filing_type: str) -> Dict[str, Any]:
    data = upload.getvalue()
    if len(data) > MAX_UPLOAD_BYTES:
        raise ValueError("file is larger than 20 MB")
    ext = Path(upload.name).suffix.lower()
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "upload" + ext)
        with open(path, "wb") as fh:
            fh.write(data)
        return _parse_path(path, upload.name, ext, form_year, csv_filing_type)


def _load_fixture(name: str, form_year: Optional[str], csv_filing_type: str) -> Dict[str, Any]:
    path = FIXTURES_DIR / name
    return _parse_path(str(path), name, path.suffix, form_year, csv_filing_type)


# ----------------------------------------------------------------------------
# Confirmation gate
# ----------------------------------------------------------------------------

def _review_frame(stmt: Dict[str, Any]) -> pd.DataFrame:
    rows = []
    for key, item in (stmt.get("line_items") or {}).items():
        raw = item.get("raw_text")
        rows.append({
            "Confirmed": item.get("human_confirmed") is True,
            "Key": key,
            "Value": _value_text(item.get("value")),
            "Unit": item.get("unit") or "",
            "Page": item.get("page"),
            "Page check": "OK" if _page_ok(item.get("page")) else "⚠ MISSING PAGE",
            "Section": item.get("section") or "",
            "Extracted text": "" if raw is None else str(raw),
            "Period": item.get("period") or "",
        })
    df = pd.DataFrame(rows, columns=["Confirmed", "Key", "Value", "Unit", "Page", "Page check",
                                     "Section", "Extracted text", "Period"])
    df["Page"] = pd.to_numeric(df["Page"], errors="coerce")
    return df


def _stamp_if_confirmed(stmt: Dict[str, Any]) -> None:
    if (stmt.get("line_items") or {}) and not _unconfirmed(stmt):
        stmt["status"] = "HUMAN_CONFIRMED"
        stmt["confirmed_at_utc"] = datetime.now(timezone.utc).isoformat(timespec="seconds")


def _apply_review(stmt: Dict[str, Any], edited: pd.DataFrame) -> List[str]:
    """Write reviewed values back into the statement. Returns a list of problems."""
    problems: List[str] = []
    items = stmt.get("line_items") or {}
    for _, row in edited.iterrows():
        key = _s(row["Key"])
        item = items.get(key)
        if not isinstance(item, dict):
            continue
        text = _s(row["Value"])
        resolved = rji_parser.resolve_key(key)
        is_bool = bool(resolved) and resolved[0] in _BOOL_BASES
        ok = True
        new_value = item.get("value")
        if text != _value_text(item.get("value")):
            if is_bool:
                parsed, why = _parse_bool_text(text)
            else:
                parsed, code, why = rji_parser.parse_number(text)
                if code:
                    parsed = None
            if why is not None or parsed is None:
                problems.append(f"{key}: {why or 'invalid value'}; edit not applied, item left unconfirmed")
                ok = False
            else:
                new_value = parsed
                item["edited_by_human"] = True
        page_raw = row["Page"]
        page = None
        if not pd.isna(page_raw) and int(page_raw) >= 1:
            page = int(page_raw)
        item["value"] = new_value
        item["unit"] = _s(row["Unit"]) or None
        item["page"] = page
        item["section"] = _s(row["Section"]) or None
        item["human_confirmed"] = bool(row["Confirmed"]) and ok
    _stamp_if_confirmed(stmt)
    return problems


def _bulk_confirm(stmt: Dict[str, Any], only_with_page: bool) -> int:
    n = 0
    for item in (stmt.get("line_items") or {}).values():
        if not isinstance(item, dict) or item.get("human_confirmed") is True:
            continue
        if only_with_page and not _page_ok(item.get("page")):
            continue
        item["human_confirmed"] = True
        item["confirmed_via"] = "bulk"
        n += 1
    _stamp_if_confirmed(stmt)
    return n


def _clear_confirmations(stmt: Dict[str, Any]) -> None:
    items = stmt.get("line_items") or {}
    for item in items.values():
        if isinstance(item, dict):
            item["human_confirmed"] = False
            item.pop("confirmed_via", None)
    stmt.pop("confirmed_at_utc", None)
    if items:
        stmt["status"] = "AWAITING_CONFIRMATION"


# ----------------------------------------------------------------------------
# Presentation helpers
# ----------------------------------------------------------------------------

_COLORS = {"ok": "#2e7d32", "warn": "#b26a00", "hold": "#b71c1c", "info": "#1565c0", "neutral": "#546e7a"}
_TRIGGER_KIND = {"UNVERIFIED_HOLD": "hold", "PAGE_PENDING": "warn",
                 "HEURISTIC_UNVERIFIED": "warn", "PUBLISHED_VERIFIED": "ok"}


def _badge(text: Any, kind: str = "neutral") -> str:
    return (f'<span style="background:{_COLORS.get(kind, _COLORS["neutral"])};color:#fff;'
            f'padding:2px 9px;border-radius:10px;font-size:0.78rem;font-weight:600;'
            f'margin-right:6px;display:inline-block">{html.escape(str(text))}</span>')


def _pill(label: str, value: str) -> str:
    return (f'<span style="border:1px solid rgba(128,128,128,0.45);padding:2px 9px;border-radius:10px;'
            f'font-size:0.82rem;margin:0 6px 4px 0;display:inline-block">'
            f'<span style="opacity:.7">{html.escape(label)}</span> <b>{html.escape(value)}</b></span>')


def _chips(chips: List[Tuple[str, str]]) -> None:
    if not chips:
        return
    st.markdown('<div style="line-height:2.1">' + "".join(_badge(t, k) for t, k in chips) + "</div>",
                unsafe_allow_html=True)


def _callout(label: str, text: str, color: str = "#1565c0") -> None:
    st.markdown(
        f'<div style="border-left:4px solid {color};background:rgba(128,128,128,0.10);'
        f'padding:8px 12px;border-radius:4px;margin:6px 0"><b>{html.escape(label)}</b> '
        f'{html.escape(text)}</div>', unsafe_allow_html=True)


def _df(rows: List[Dict[str, Any]]) -> None:
    st.dataframe(pd.DataFrame(rows).astype(str), hide_index=True)


def _bucket(f: Dict[str, Any]) -> str:
    fs, gate, trig = f.get("finding_status"), f.get("gate_status"), f.get("trigger_config_status")
    if gate == "PUBLISHABLE" and fs in FLAG_STATUSES:
        return "actionable"
    if (trig == "UNVERIFIED_HOLD" or fs == "INSUFFICIENT_DATA"
            or gate in {"BLOCKED_MISSING_EVIDENCE", "AWAITING_CONFIRMATION"}):
        return "held"
    return "clear"


def _held_rank(f: Dict[str, Any]) -> int:
    if f.get("trigger_config_status") == "UNVERIFIED_HOLD":
        return 0
    if f.get("finding_status") == "INSUFFICIENT_DATA":
        return 2
    return 1


_HELD_LABELS = {0: "Held for source verification", 1: "Flagged but not yet publishable",
                2: "Needs more data"}


def _plain_status(f: Dict[str, Any], bucket: str) -> Tuple[str, str]:
    fs, gate, trig = f.get("finding_status"), f.get("gate_status"), f.get("trigger_config_status")
    if bucket == "actionable":
        return "Lead to chase", "warn"
    if bucket == "held":
        if gate == "AWAITING_CONFIRMATION":
            return "Awaiting confirmation", "info"
        if trig == "UNVERIFIED_HOLD":
            return "Held · source check pending", "hold"
        if fs == "INSUFFICIENT_DATA":
            return "Needs more data", "neutral"
        return "Flag found · not yet publishable", "warn"
    if fs == "NOT_APPLICABLE":
        return "Not applicable", "neutral"
    return "Checked · no flag", "ok"


def _blocking_fields(f: Dict[str, Any]) -> List[str]:
    return _dedup([e.get("field") for e in (f.get("input_validation_errors") or [])
                   if e.get("code") in BLOCKING_CODES])


def _reason(f: Dict[str, Any]) -> str:
    gate, fs, trig = f.get("gate_status"), f.get("finding_status"), f.get("trigger_config_status")
    if gate == "AWAITING_CONFIRMATION":
        return "Waiting on human confirmation of: " + _short_list(f.get("unconfirmed_fields") or [])
    if fs == "INSUFFICIENT_DATA":
        miss = f.get("missing_fields") or _blocking_fields(f)
        if "form_year_config" in miss:
            return "The Form 990 label map is not configured for this tax year."
        if miss:
            return f"Missing {len(miss)} input(s): " + _short_list(miss)
        return "Required inputs are missing or invalid."
    if trig == "UNVERIFIED_HOLD":
        return f.get("status_note") or ("Held until the cited source is verified. "
                                         "Numbers shown are for inspection only.")
    if gate == "BLOCKED_MISSING_EVIDENCE" and f.get("blocked_reason"):
        text = str(f["blocked_reason"])
        return "Not publishable yet: " + (text if len(text) <= 220 else text[:217] + "…")
    if fs == "NOT_APPLICABLE":
        return f.get("status_note") or "This rule does not apply to this entity."
    return ""


def _key_numbers(f: Dict[str, Any]) -> List[Tuple[str, str]]:
    calc = f.get("calculation") or {}
    pairs: List[Tuple[str, str]] = []
    comp_results: List[Any] = []
    for name, comp in (calc.get("intermediate") or {}).items():
        if not isinstance(comp, dict):
            continue
        status = comp.get("status")
        if status == "COMPUTED" and comp.get("result") is not None:
            pairs.append((name, _fmt(comp["result"])))
            comp_results.append(comp["result"])
        elif status in INACTIVE:
            pairs.append((name, status))
        elif status == "UNDEFINED":
            pairs.append((name, "undefined"))
    result = calc.get("result")
    if result is not None and result not in comp_results:
        pairs.insert(0, ("result", _fmt(result)))
    if f.get("zone"):
        pairs.append(("zone", str(f["zone"])))
    return pairs


def _issue_summary(errors: List[Dict[str, Any]]) -> List[str]:
    by_code: Dict[str, List[str]] = {}
    for e in errors:
        by_code.setdefault(str(e.get("code")), []).append(str(e.get("field")))
    return [f"{code} ×{len(fields)}: " + _short_list(_dedup(fields)) for code, fields in by_code.items()]


def _details_body(f: Dict[str, Any]) -> None:
    ev = f.get("evidence") or []
    if ev:
        st.markdown("**Evidence**")
        _df([{"Line item": e.get("line_item"), "Raw value": _fmt(e.get("raw_value")),
              "Page": "⚠ MISSING" if not _page_ok(e.get("page")) else e.get("page"),
              "Section": e.get("section") or "⚠ MISSING"} for e in ev])
        st.caption(f"Source: {f.get('source_document')} · period {f.get('source_period')}")
    else:
        st.caption("No evidence entries; nothing to cite for this rule.")
    calc = f.get("calculation") or {}
    st.markdown("**Formula**")
    st.code(str(f.get("formula") or ""), language="text")
    inputs = calc.get("inputs") or {}
    if inputs:
        st.markdown("**Inputs used**")
        _df([{"Input": k, "Value": _fmt(v)} for k, v in inputs.items()])
    comps = [{"Component": n, "Status": c.get("status"), "Result": _fmt(c.get("result")),
              "Detail": c.get("reason") or c.get("formula") or ""}
             for n, c in (calc.get("intermediate") or {}).items() if isinstance(c, dict)]
    if comps:
        st.markdown("**Components**")
        _df(comps)
    issues = _issue_summary(f.get("input_validation_errors") or [])
    if issues:
        st.markdown("**Data issues**")
        for line in issues:
            st.markdown(f"- {line}")
    if f.get("limitations"):
        st.markdown("**Limitations**")
        for lim in f["limitations"]:
            st.markdown(f"- {lim}")


def _details(f: Dict[str, Any], key: str, nested: bool) -> None:
    # Streamlit forbids expanders inside expanders, so nested cards use a toggle instead.
    if nested:
        if st.checkbox("Show evidence & inputs", key=f"detail_{key}"):
            _details_body(f)
    else:
        with st.expander("Evidence & inputs"):
            _details_body(f)


def _plain_english_summary(f: dict) -> tuple[str, str, str]:
    """Return (status_line, summary_sentence, interview_question) in plain English."""
    rule_id = f.get("rule_id", "")
    calc = f.get("calculation") or {}
    inputs = calc.get("inputs") or {}
    inter = calc.get("intermediate") or {}

    def _val(key: str):
        v = inputs.get(key)
        return v.get("value") if isinstance(v, dict) else v

    def _pct(num, den):
        try:
            return f"{(float(num) / float(den)) * 100:.1f}%"
        except (TypeError, ValueError, ZeroDivisionError):
            return None

    # Rule-specific newsroom phrasing
    if rule_id == "NPO-01":
        prog, tot = _val("functional_program_expenses_t"), _val("total_functional_expenses_t")
        pct = _pct(prog, tot)
        if pct:
            summary = f"**{pct}** of reported expenses went to programs (**${float(prog):,.0f}** of **${float(tot):,.0f}**). The rest went to overhead, admin, or fundraising."
            q = f"Your filing shows {pct} of expenses went to programs (${float(prog):,.0f} of ${float(tot):,.0f}). How did you allocate shared costs like salaries and rent between program work and overhead?"
        else:
            summary = "Program expense totals are missing, so the program spending share cannot be calculated yet."
            q = "Can you provide the breakdown of program, management, and fundraising expenses for this filing year?"
        status = "Do not cite as a red flag — descriptive ratio, source check pending"
        return status, summary, q

    if rule_id == "NPO-03":
        ind, tot = _val("voting_members_independent_t"), _val("voting_members_total_t")
        pct = _pct(ind, tot)
        comp_held = any(
            isinstance(v, dict) and str(v.get("status", "")).upper() == "HELD"
            for v in inter.values()
        )
        comp_note = " Executive pay totals are **held** (Part VII / Schedule J not verified yet)." if comp_held else ""
        if pct:
            summary = f"**{int(float(ind))} of {int(float(tot))}** voting board members (**{pct}**) are independent.{comp_note}"
            q = f"Your filing lists {int(float(ind))} independent voting members out of {int(float(tot))}. What ties do the remaining voting members have to the organization, and how are conflicts of interest handled on pay votes?"
        else:
            summary = f"Board independence data is incomplete.{comp_note}"
            q = "How many voting board members are independent, and how does the board handle conflicts of interest?"
        status = "Do not cite pay totals — held pending source verification" if comp_held else "Check source before publishing"
        return status, summary, q

    if rule_id == "NPO-04":
        current = st.session_state.get("stmt") or {}
        q = "Did you file a Schedule L covering any transactions with board members, officers, or related businesses for this year? If so, can you share it?"
        if current.get("schedule_l_filed") is False:
            summary = ("Schedule L (Transactions With Interested Persons) is **not filed in this XML**. "
                       "Organizations with no reportable interested-person transactions are not required "
                       "to file it. The XML alone cannot distinguish \u201cnone reported\u201d from \u201cnot included\u201d, "
                       "so confirm with the organization.")
            return "Not filed in this XML", summary, q
        missing = f.get("missing_fields") or []
        summary = "Schedule L (insider / interested-person transactions) was not captured in this file. Either none were reported, or the XML omitted them."
        status = f"Incomplete \u2014 missing {len(missing)} Schedule L field(s)"
        return status, summary, q

    # Generic fallback for GAAP or other rules
    summary = f.get("title", "Review required for this check.")
    q = f.get("journalist_question") or "Can you explain the figures reported in this section of the filing?"
    status = "Actionable — verify against source" if f.get("severity") else "Do not cite yet — held or incomplete"
    return status, summary, q

def _render_card(f: Dict[str, Any], prefix: str, nested: bool) -> None:
    status_line, summary, question = _plain_english_summary(f)
    compact = f.get("finding_status") == "INSUFFICIENT_DATA"

    with st.container(border=True):
        st.markdown(f"#### {f.get('rule_id')} · {f.get('title')}")
        st.caption(status_line)
        st.markdown(summary)
        st.info(f"**Ask the organization:** {question}")

        if compact:
            _details(f, f"{prefix}_{f.get('rule_id')}", nested)
            return

        pairs = _key_numbers(f)
        if pairs:
            st.markdown("".join(_pill(k, v) for k, v in pairs), unsafe_allow_html=True)
        if f.get("bands"):
            st.markdown("**Bands crossed (display only, unscored):** " + ", ".join(f"`{b}`" for b in f["bands"]))
        if "composite_output" in f:
            st.markdown(f"**Composite M-Score:** not computed (`{f.get('composite_status')}`); "
                        f"output `{f.get('composite_output')}`")
        

        if f.get("heuristic_label"):
            st.caption(f"_{f['heuristic_label']}_")
        lims = [l for l in (f.get("limitations") or []) if l != f.get("heuristic_label")]
        if lims:
            extra = f" (+{len(lims) - 2} more in details)" if len(lims) > 2 else ""
            st.caption("Limits: " + " • ".join(lims[:2]) + extra)
        _details(f, f"{prefix}_{f.get('rule_id')}_{id(f)}", nested)



def _render_clear_table(items: List[Dict[str, Any]]) -> None:
    rows = []
    for f in items:
        text, _ = _plain_status(f, "clear")
        nums = ", ".join(f"{k}={v}" for k, v in _key_numbers(f))
        note = f.get("status_note") or ("Computed; no band crossed" if f.get("finding_status") == "NO_FLAG" else "")
        rows.append({"Rule": f"{f.get('rule_id')} · {f.get('title')}", "Result": text,
                     "Key numbers": nums or "-", "Note": note})
    _df(rows)


def _render_held_group(items: List[Dict[str, Any]], nested: bool, prefix: str) -> None:
    last = None
    for f in sorted(items, key=_held_rank):
        rank = _held_rank(f)
        if rank != last:
            st.markdown(f"**{_HELD_LABELS[rank]}**")
            last = rank
        _render_card(f, prefix, nested)


def _label_map_coverage(stmt: Dict[str, Any]) -> List[Tuple[str, str]]:
    if stmt.get("filing_type") != "IRS_FORM_990" or stmt.get("extraction_method") != "xml":
        return []
    periods = stmt.get("periods") or []
    year = str(stmt.get("label_map_year") or (periods[0] if periods else ""))
    try:
        with open(_label_map_path(year), encoding="utf-8") as fh:
            section = json.load(fh).get(year) or {}
    except (OSError, ValueError):
        return [("label map unreadable", "hold")]
    chips: List[Tuple[str, str]] = []
    read = stmt.get("line_items") or {}
    for key, spec in (section.get("fields") or {}).items():
        spec = spec if isinstance(spec, dict) else {}
        if key in read:
            chips.append((f"{key} · read", "ok"))
        elif spec.get("schedule_l_fields") and stmt.get("schedule_l_filed") is False:
            chips.append((f"{key} · not filed in this XML", "neutral"))
        elif spec.get("requires_aggregation"):
            chips.append((f"{key} · needs aggregation", "warn"))
        elif not spec.get("xpath"):
            chips.append((f"{key} · xpath unset", "neutral"))
        else:
            chips.append((f"{key} · not found in XML", "warn"))
    for key in (section.get("held_compensation_keys") or {}):
        if key != "status_note":
            chips.append((f"{key} · HELD", "hold"))
    return chips


# ----------------------------------------------------------------------------
# Session state
# ----------------------------------------------------------------------------

st.session_state.setdefault("stmt", None)
st.session_state.setdefault("editor_version", 0)
st.session_state.setdefault("review_problems", [])
st.session_state.setdefault("flash", None)

# ----------------------------------------------------------------------------
# Sidebar: filters, loader, options
# ----------------------------------------------------------------------------

with st.sidebar:
    st.markdown("### Desk controls")
    view = st.radio("Show", ["All", "Actionable", "Gated & Held"], key="view_filter",
                    help="Actionable = publishable leads. Gated & Held = held for verification, "
                         "blocked, or missing data.")
    st.divider()

    load_clicked, loader = False, None
    with st.expander("Load a statement", expanded=st.session_state["stmt"] is None):
        mode = st.radio("Source", ["Upload a file", "Demo fixture"], horizontal=True)
        year_options = [AUTO_YEAR] + rji_parser.available_map_years(str(CONFIG_DIR))
        form_year = st.selectbox(
            "Form 990 tax year", year_options, index=0,
            help="Auto-detect reads <TaxYr> from the XML header and picks the matching "
                 "label map. Manual years are for testing older/newer filings.")
        csv_type = st.selectbox("CSV filing type", ["GAAP_3_STATEMENT", "IRS_FORM_990"])
        if mode == "Upload a file":
            upload = st.file_uploader("CSV · XML (Form 990) · JSON (PDF/LLM)", type=["csv", "xml", "json"])
            load_clicked = st.button("Load uploaded file", disabled=upload is None)
            if load_clicked and upload is not None:
                loader = lambda: _load_upload(upload, form_year, csv_type)  # noqa: E731
        else:
            fixtures = _list_fixtures()
            if not fixtures:
                st.info(f"No demo fixtures found in {FIXTURES_DIR}.")
            choice = st.selectbox("Demo fixture", fixtures or ["(none available)"])
            load_clicked = st.button("Load demo fixture", disabled=not fixtures)
            if load_clicked and fixtures:
                loader = lambda: _load_fixture(choice, form_year, csv_type)  # noqa: E731

    with st.expander("Engine options"):
        trigger_on = st.toggle(
            "Run unverified heuristic bands", value=False,
            help="Rulebook default is OFF. Bands are newsroom heuristics, not validated thresholds. "
                 "Severity stays unscored either way in v1.8.")
        disclose_on = st.toggle(
            "Show heuristic disclosure", value=False,
            help="Required, together with the toggle above, before a heuristic finding can be publishable.")
        st.markdown("**Entity facts (Altman screen)**")
        manufacturer = {"Unknown": None, "Yes": True, "No": False}[
            st.selectbox("Manufacturer?", ["Unknown", "Yes", "No"])]
        public_co = {"Unknown": None, "Yes": True, "No": False}[
            st.selectbox("Publicly traded?", ["Unknown", "Yes", "No"])]
        financial_entity = st.checkbox("Financial entity (skips Beneish)", value=False)
        rp_base = st.radio("Related-party base (GAAP-05)", ["total_revenue", "total_expenses"])
        st.caption(f"Engine: {getattr(rji_engine, 'ENGINE_VERSION', 'unknown')}")

options = rji_engine.EngineOptions(
    trigger_enabled_by_user=trigger_on,
    heuristic_disclosure_enabled=disclose_on,
    is_manufacturer=manufacturer,
    is_public=public_co,
    is_financial_entity=financial_entity,
    rp_base_type=rp_base,
)

if loader is not None:
    try:
        st.session_state["stmt"] = loader()
        st.session_state["editor_version"] += 1
        st.session_state["review_problems"] = []
        st.session_state["flash"] = None
    except Exception as exc:
        st.session_state["stmt"] = None
        st.error(f"Could not load the input: {exc}")

stmt: Optional[Dict[str, Any]] = st.session_state["stmt"]

# ----------------------------------------------------------------------------
# Desk header (single disclaimer)
# ----------------------------------------------------------------------------

if stmt:
    meta = " · ".join(html.escape(str(x)) for x in [
        stmt.get("entity_name") or "UNKNOWN", stmt.get("filing_type") or "UNKNOWN",
        ", ".join(map(str, stmt.get("periods") or [])) or "no periods",
        stmt.get("source_document") or "no source"])
else:
    meta = "No statement loaded"

st.markdown(
    '<div style="display:flex;flex-wrap:wrap;align-items:baseline;gap:14px;margin-bottom:2px">'
    '<span style="font-size:1.45rem;font-weight:700">🔎 Forensic Red-Flag Desk</span>'
    f'<span style="opacity:.75;font-size:.95rem">{meta}</span></div>'
    '<div style="border-left:4px solid #b26a00;background:rgba(178,106,0,0.10);padding:6px 12px;'
    f'border-radius:4px;font-size:.85rem;margin-bottom:8px">{html.escape(DISCLAIMER)}</div>',
    unsafe_allow_html=True)

if stmt is None:
    st.info("Open **Load a statement** in the sidebar and pick a file or a demo fixture.")
    st.stop()

# Parser filing notes: auto-detected year warnings, "Not filed in this XML", etc.
for _note in (stmt.get("filing_notes") or []):
    _msg = _note.get("message") if isinstance(_note, dict) else str(_note)
    if not _msg:
        continue
    if isinstance(_note, dict) and _note.get("level") == "warning":
        st.warning(_msg)
    else:
        st.info(_msg)

# ----------------------------------------------------------------------------
# Gate + engine
# ----------------------------------------------------------------------------

pending = _unconfirmed(stmt)
needs_review = bool(pending) or stmt.get("status") == "AWAITING_CONFIRMATION"
result: Optional[Dict[str, Any]] = None
engine_error: Optional[str] = None
if not needs_review:
    try:
        result = rji_engine.evaluate(stmt, options)
    except Exception as exc:
        engine_error = str(exc)

buckets: Dict[str, List[Dict[str, Any]]] = {"actionable": [], "held": [], "clear": []}
if result:
    for finding in result.get("findings", []):
        buckets[_bucket(finding)].append(finding)

# KPI strip ----------------------------------------------------------------------------
k1, k2, k3, k4 = st.columns(4)
dash = "—"
k1.metric("Actionable leads", len(buckets["actionable"]) if result else dash,
          help="Publishable findings with a flag.")
k2.metric("Gated & held", len(buckets["held"]) if result else dash,
          help="Held for verification, blocked, or missing data.")
k3.metric("Checked · no flag / N/A", len(buckets["clear"]) if result else dash)
k4.metric("Awaiting confirmation", len(pending),
          help="Line items a human has not yet confirmed. The engine is blocked while this is above zero.")

# ----------------------------------------------------------------------------
# Tabs
# ----------------------------------------------------------------------------

tab_desk, tab_audit = st.tabs(["Story Desk", "Audit & Confirmation"])

with tab_desk:
    if needs_review:
        st.warning(f"**Evaluation blocked.** {len(pending)} line item(s) are awaiting human confirmation. "
                   "Open the **Audit & Confirmation** tab, check each value against the source, and confirm "
                   "them. No rules run until every item is confirmed.")
    elif engine_error:
        st.error(f"Engine error: {engine_error}")
    elif result is not None:
        if result.get("engine_status") != "OK":
            st.error(f"Engine status: {result.get('engine_status')}. This filing type is not supported; "
                     "check the filing_type of the loaded input.")
        if not trigger_on:
            st.caption("Heuristic bands are off (rulebook default). Turn them on under Engine options "
                       "to see divergence flags.")
        elif not disclose_on:
            st.caption("Heuristic bands are on, but findings stay unpublishable until heuristic "
                       "disclosure is enabled.")

        if view == "Actionable":
            if buckets["actionable"]:
                for f in buckets["actionable"]:
                    _render_card(f, "act", nested=False)
            else:
                st.info("No actionable leads. Switch to **All** or **Gated & Held** to see what is held.")
        elif view == "Gated & Held":
            if buckets["held"]:
                _render_held_group(buckets["held"], nested=False, prefix="held")
            else:
                st.info("Nothing is gated or held.")
        else:
            if buckets["actionable"]:
                for f in buckets["actionable"]:
                    _render_card(f, "act", nested=False)
            else:
                st.info("No publishable leads yet. Held and incomplete checks are listed below.")
            if buckets["held"]:
                with st.expander(f"Held & Incomplete Checks ({len(buckets['held'])})", expanded=False):
                    _render_held_group(buckets["held"], nested=True, prefix="heldx")
            if buckets["clear"]:
                with st.expander(f"Checked · no flag / not applicable ({len(buckets['clear'])})", expanded=False):
                    _render_clear_table(buckets["clear"])

with tab_audit:
    items = stmt.get("line_items") or {}
    flash = st.session_state.pop("flash", None)
    if flash:
        st.success(flash)

    st.markdown("#### Confirmation gate")
    total = len(items)
    confirmed = total - len(pending)
    if total:
        st.progress(confirmed / total, text=f"{confirmed} of {total} line items confirmed")
    if needs_review:
        st.warning("Compare each value with the source document, correct it if needed, then confirm. "
                   "The engine stays blocked until every item is confirmed.")
    elif total:
        st.success("All line items are confirmed. You can still edit values or unconfirm items below; "
                   "the engine re-runs after you save.")
    else:
        st.info("The parser read no line items. For Form 990 XML this is expected until the label map "
                "has verified xpaths (they are null by design).")

    missing_pg = _missing_pages(stmt)
    if missing_pg:
        st.warning(f"{len(missing_pg)} item(s) have no page reference: {_short_list(missing_pg, 8)}. "
                   "Findings that rely on them are blocked from publication.")

    for p in st.session_state.pop("review_problems", []):
        st.error(p)

    if total:
        with st.container(border=True):
            st.markdown("**Bulk confirm**")
            ack = st.checkbox("I compared these values with the source document.", key="bulk_ack")
            st.caption("Bulk actions use the last saved values. Click **Save review** first if you "
                       "edited cells in the table.")
            b1, b2, b3 = st.columns(3)
            if b1.button("Confirm items with a page", disabled=not ack):
                n = _bulk_confirm(stmt, only_with_page=True)
                st.session_state["flash"] = (f"Confirmed {n} item(s) with a page reference. "
                                             "Items without a page remain unconfirmed.")
                st.session_state["editor_version"] += 1
                st.rerun()
            if b2.button("Confirm all items", disabled=not ack):
                n = _bulk_confirm(stmt, only_with_page=False)
                st.session_state["flash"] = (f"Confirmed {n} item(s). Findings that rely on items "
                                             "without a page reference will still be blocked from publication.")
                st.session_state["editor_version"] += 1
                st.rerun()
            if b3.button("Clear all confirmations"):
                _clear_confirmations(stmt)
                st.session_state["flash"] = "All confirmations cleared; the engine is blocked again."
                st.session_state["editor_version"] += 1
                st.rerun()

        version = st.session_state["editor_version"]
        edited = st.data_editor(
            _review_frame(stmt),
            key=f"review_editor_{version}",
            hide_index=True,
            num_rows="fixed",
            disabled=["Key", "Page check", "Extracted text", "Period"],
            column_config={
                "Confirmed": st.column_config.CheckboxColumn("Confirmed", help="Tick after checking the source."),
                "Value": st.column_config.TextColumn("Value", help="Edit if the extraction is wrong."),
                "Page": st.column_config.NumberColumn("Page", min_value=1, step=1, format="%d"),
                "Page check": st.column_config.TextColumn("Page check"),
            },
        )
        if st.button("Save review", type="primary"):
            st.session_state["review_problems"] = _apply_review(stmt, edited)
            st.session_state["editor_version"] += 1
            st.rerun()

    with st.expander("Developer / Audit Details", expanded=False):
        st.markdown("#### Coverage")
        parser_chips = [(f"{m} · missing", "hold" if m == "form_year_config" else "warn")
                        for m in (stmt.get("missing_fields") or [])]
        map_chips = _label_map_coverage(stmt)
        engine_chips: List[Tuple[str, str]] = []
        if result:
            for f in result.get("findings", []):
                for m in (f.get("missing_fields") or []):
                    engine_chips.append((f"{f.get('rule_id')}: {m}", "neutral"))
        if parser_chips:
            st.caption("Parser: fields it could not read")
            _chips(parser_chips)
        if map_chips:
            st.caption("Form 990 label map: field coverage (read / needs aggregation / xpath unset / HELD)")
            _chips(map_chips)
        if engine_chips:
            st.caption("Engine: inputs missing per rule")
            _chips(engine_chips[:40])
            if len(engine_chips) > 40:
                st.caption(f"… and {len(engine_chips) - 40} more in the raw JSON below.")
        if not (parser_chips or map_chips or engine_chips):
            st.caption("No coverage gaps reported.")
        if stmt.get("unmapped_fields"):
            st.caption("Unmapped names (ignored, never guessed): " + ", ".join(f"`{u}`" for u in stmt["unmapped_fields"]))
        if stmt.get("input_validation_errors"):
            st.markdown("**Parser validation notes**")
            _df([{"Field": e.get("field"), "Code": e.get("code"), "Reason": e.get("reason")}
                 for e in stmt["input_validation_errors"]])

        st.markdown("#### Raw JSON")
        st.caption("Parsed / reviewed input (JSON)")
        st.json(stmt, expanded=False)
        if result is not None:
            st.caption("Engine output (JSON)")
            st.json(result, expanded=False)
        else:
            st.caption("Engine output is unavailable until all line items are confirmed.")

    st.markdown("#### Export")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    base_name = _slug((result or {}).get("entity_name") or stmt.get("entity_name"))
    d1, d2 = st.columns(2)
    with d1:
        if result is not None:
            st.download_button(
                "Download engine JSON output",
                data=json.dumps(result, indent=2, ensure_ascii=False, default=str),
                file_name=f"rji_engine_output_{base_name}_{stamp}.json",
                mime="application/json", key="dl_engine_audit")
        else:
            st.button("Download engine JSON output", disabled=True, key="dl_engine_disabled",
                      help="Unavailable until all line items are confirmed.")
    with d2:
        st.download_button(
            "Download reviewed input (audit trail)",
            data=json.dumps(stmt, indent=2, ensure_ascii=False, default=str),
            file_name=f"rji_reviewed_input_{base_name}_{stamp}.json",
            mime="application/json", key="dl_input_audit")

with st.sidebar:
    st.divider()
    st.markdown("### Export")
    if result is not None:
        st.download_button(
            "Engine JSON",
            data=json.dumps(result, indent=2, ensure_ascii=False, default=str),
            file_name=f"rji_engine_output_{_slug(result.get('entity_name'))}_"
                      f"{datetime.now(timezone.utc).strftime('%Y%m%d')}.json",
            mime="application/json", key="dl_engine_sidebar")
    else:
        st.caption("Engine JSON is available once all items are confirmed.")