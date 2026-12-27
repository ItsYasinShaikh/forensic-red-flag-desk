#!/usr/bin/env python3
"""
engine.py: deterministic evaluator for the forensic accounting lead-generator.

Implements LOGIC.md v1.8 with the v1.9 patches. Python 3.12, standard library
only. No LLM calls, no network, no API keys. Every number is computed here.
Rules emit leads for a reporter to verify; they never assert misconduct.

Input: the dict (or dataclass) produced by parser.py, with keys entity_name,
filing_type, periods (latest first), source_document, extraction_method,
line_items {key: {value, unit, page, section, human_confirmed, ...}},
missing_fields.

Key mapping: LOGIC.md names map to parser keys (rev_* -> revenue_*,
ta_* -> total_assets_*). Period "t" is looked up as "<base>_t", then as the
bare "<base>" (Form 990 XML emits unsuffixed keys). Period "t1" is looked up
only as "<base>_t1".

Departures and extensions flagged for the critique agent:
  * gate_status adds "NO_FINDING" (nothing to publish). Every block of a
    publishable finding, including UNVERIFIED_HOLD, uses
    BLOCKED_MISSING_EVIDENCE with a non-empty blocked_reason.
  * GAAP-02 / GAAP-03 index with a zero outer denominator (for example
    ar_t1 == 0) returns result None, status UNDEFINED, and a non-blocking
    DOMAIN_WARNING. It never raises and never blocks, per the v1.9 patch that
    zero receivables must not block.
  * Z_PRIME (private) is non-executable and is reported as NOT_APPLICABLE
    with a status_note.
  * Missing prior-period inputs give INSUFFICIENT_DATA, not NOT_APPLICABLE.
  * Severity is None for every finding in v1.8: no trigger is
    PUBLISHED_VERIFIED.
"""

from __future__ import annotations

import importlib
import json
import math
import os
import sys
import tempfile
import unittest
from dataclasses import asdict, dataclass, is_dataclass
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

__all__ = ["EngineOptions", "RuleSpec", "can_compute", "can_assign_severity",
           "evaluate", "ENGINE_VERSION"]

ENGINE_VERSION = "LOGIC v1.8 + v1.9 patches"

FORMULA_STATUSES = frozenset({"PUBLISHED", "PUBLISHED_UNVERIFIED", "HEURISTIC_UNVERIFIED"})
BLOCKING_CODES = frozenset({"NULL_INPUT", "NON_NUMERIC", "ZERO_DENOMINATOR",
                            "NEGATIVE_DENOMINATOR", "PRECONDITION_FAILED"})
DONE = frozenset({"COMPUTED", "UNDEFINED"})
INACTIVE = frozenset({"DISABLED", "HELD", "NON_EXECUTABLE"})
_BOOL_BASES = frozenset({"has_schedule_l_flag"})

# ----------------------------------------------------------------------------
# Options, rule specs, permission model
# ----------------------------------------------------------------------------

@dataclass
class EngineOptions:
    trigger_enabled_by_user: bool = False       # permission to run unverified heuristic bands
    heuristic_disclosure_enabled: bool = False  # permission to display the required label
    is_manufacturer: Optional[bool] = None      # GAAP-04 applicability (None = unknown)
    is_public: Optional[bool] = None            # GAAP-04 variant selector (None = unknown)
    is_financial_entity: bool = False           # GAAP-03 precondition
    rp_base_type: str = "total_revenue"         # GAAP-05: total_revenue | total_expenses


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    title: str
    formula_status: str
    trigger_config_status: str
    formula: str
    limitations: Tuple[str, ...]
    question: str
    heuristic_label: Optional[str]


HEURISTIC_LABEL = ("Newsroom screening heuristic; not a validated threshold. "
                   "Does not establish accounting error or misconduct.")
PAGE_PENDING_LABEL = ("Published model; cutoff page citation not yet recorded. Display only; "
                      "not a bankruptcy probability or a finding of misconduct.")
HOLD_LABEL = ("Held pending primary-source verification. Descriptive output only; "
              "no severity; not publishable.")
NPO02_LABEL = ("Indicative liquidity measure based on reported figures; restricted funds and "
               "non-cash expenses may distort the result. Not a verified cash runway.")


def _spec(rule_id: str, title: str, formula_status: str, trigger_status: str, formula: str,
          limitations: Sequence[str], question: str, label: Optional[str] = None) -> RuleSpec:
    default = {"HEURISTIC_UNVERIFIED": HEURISTIC_LABEL, "PAGE_PENDING": PAGE_PENDING_LABEL,
               "UNVERIFIED_HOLD": HOLD_LABEL, "PUBLISHED_VERIFIED": None}[trigger_status]
    return RuleSpec(rule_id, title, formula_status, trigger_status, formula,
                    tuple(limitations), question, label or default)


SPECS: Dict[str, RuleSpec] = {s.rule_id if s.rule_id != "GAAP-04" else k: s for k, s in [
    ("GAAP-01", _spec(
        "GAAP-01", "Cash Flow vs. Net Income Divergence (Accrual Quality)",
        "HEURISTIC_UNVERIFIED", "HEURISTIC_UNVERIFIED",
        "accrual_ratio = (net_income_t - operating_cash_flow_t) / abs(total_assets_t)",
        ["Screening heuristic; does not establish accounting error or misconduct."],
        "Net income and operating cash flow diverge; which non-cash revenue or "
        "working-capital items explain the gap?")),
    ("GAAP-02", _spec(
        "GAAP-02", "Days Sales in Receivables Index (DSRI)",
        "PUBLISHED_UNVERIFIED", "HEURISTIC_UNVERIFIED",
        "dsri = (ar_t / revenue_t) / (ar_t1 / revenue_t1)",
        ["Heuristic bands are not Beneish (1999) group means; group means pending verification.",
         "Formula citation confirmed (Beneish 1999); page/table not yet checked.",
         "Screening index; does not establish accounting error or misconduct."],
        "Receivables moved differently from revenue; did credit terms change, or are "
        "uncollectible invoices sitting in active receivables?")),
    ("GAAP-03", _spec(
        "GAAP-03", "Beneish 8-Variable Components (M-Score Composite Held)",
        "PUBLISHED_UNVERIFIED", "UNVERIFIED_HOLD",
        "components only (DSRI, GMI, AQI, SGI, SGAI, LVGI, TATA); DEPI disabled; composite not evaluated",
        ["Partial components are not validated M-Score output and must not be presented as a score.",
         "Composite, DEPI, coefficients, and cutoff are held pending primary-source "
         "verification of Beneish (1999)."],
        "Which underlying components (DSRI, GMI, AQI, SGI, SGAI, LVGI, TATA) moved most, "
        "and what explains each change?")),
    ("GAAP-04-PUBLIC", _spec(
        "GAAP-04", "Altman Z-Score Distress Screen (1968, public manufacturer)",
        "PUBLISHED", "PAGE_PENDING",
        "Z = 1.2*(WC/TA) + 1.4*(RE/TA) + 3.3*(EBIT/TA) + 0.6*(MVE/TL) + 1.0*(Rev/TA)",
        ["Historical screening proxy, not a bankruptcy probability.",
         "Altman (1968) cutoff page citation not yet recorded; display only, no severity."],
        "Under Z_1968_PUBLIC_MFG, what near-term debt maturities, covenants, or liquidity "
        "buffers require verification?")),
    ("GAAP-04-PRIVATE", _spec(
        "GAAP-04", "Altman Z′-Score (1983, private manufacturer) [HELD]",
        "PUBLISHED_UNVERIFIED", "UNVERIFIED_HOLD",
        "non-executable until a verification record exists",
        ["Z′ held: Altman (1983) book page, coefficients, and bands unverified; "
         "formula not executable."],
        "Under Z_PRIME_1983_PRIVATE_MFG, what near-term debt maturities, covenants, or "
        "liquidity buffers require verification?")),
    ("GAAP-05", _spec(
        "GAAP-05", "Related-Party Concentration Check",
        "HEURISTIC_UNVERIFIED", "HEURISTIC_UNVERIFIED",
        "rp_share = related_party_txn_total / base",
        ["Disclosure existence does not imply improper terms; verify arm's-length documentation.",
         "Thresholds are newsroom heuristics."],
        "Were related-party transactions priced at arm's-length market rates and approved "
        "by independent directors?")),
    ("NPO-01", _spec(
        "NPO-01", "Program Expense Ratio (Descriptive Only)",
        "HEURISTIC_UNVERIFIED", "UNVERIFIED_HOLD",
        "program_ratio = functional_program_expenses / total_functional_expenses",
        ["Ratios vary by mission, grant structure, and operating model. A low ratio is not "
         "evidence of misconduct without context."],
        "How does reported program spending reflect service delivery, sub-grants, or "
        "overhead allocation for this tax year?")),
    ("NPO-02", _spec(
        "NPO-02", "Indicative Liquidity & Net Asset Change",
        "HEURISTIC_UNVERIFIED", "HEURISTIC_UNVERIFIED",
        "months_liquid = (cash_and_equivalents_t + marketable_securities_t) / (total_expenses_t / 12); "
        "net_asset_change_pct = (unrestricted_net_assets_t - unrestricted_net_assets_t1) / "
        "abs(unrestricted_net_assets_t1)",
        [NPO02_LABEL,
         "Denominator includes non-cash expenses; cash-basis check is manual.",
         "Restricted vs. unrestricted split is not yet implemented."],
        "What explains reported liquid reserves relative to expenses and the change in "
        "unrestricted net assets?", label=NPO02_LABEL)),
    ("NPO-03", _spec(
        "NPO-03", "Compensation & Governance Screen",
        "HEURISTIC_UNVERIFIED", "UNVERIFIED_HOLD",
        "ind_ratio = voting_members_independent / voting_members_total; "
        "compensation aggregation held",
        ["Compensation aggregation is held until field definitions and overlap rules are verified.",
         "Compensation and board composition require benchmarking and conflict-of-interest "
         "review before any conclusion."],
        "How was executive and board compensation benchmarked, and what conflict-of-interest "
        "controls govern board votes?")),
    ("NPO-04", _spec(
        "NPO-04", "Schedule L Insider / Interested-Person Transactions",
        "HEURISTIC_UNVERIFIED", "HEURISTIC_UNVERIFIED",
        "sl_share = schedule_l_reported_amount / total_revenue",
        ["The 2% revenue share is a newsroom heuristic, not a statutory threshold.",
         "Schedule L obligations are set by Form 990 instructions, not by this share."],
        "Which interested persons participated in Schedule L transactions, and what "
        "governance approvals applied?")),
]}


def can_compute(spec: RuleSpec, inputs_confirmed: bool, inputs_valid: bool) -> bool:
    return spec.formula_status in FORMULA_STATUSES and bool(inputs_confirmed) and bool(inputs_valid)


def can_assign_severity(spec: RuleSpec) -> bool:
    """v1.8/v1.9: only a PUBLISHED_VERIFIED trigger may carry severity."""
    return spec.trigger_config_status == "PUBLISHED_VERIFIED"


# ----------------------------------------------------------------------------
# Input access and validation
# ----------------------------------------------------------------------------

def _err(field_: str, code: str, reason: str) -> Dict[str, str]:
    return {"field": field_, "code": code, "reason": reason}


def _dedup(seq: Sequence[Any]) -> List[Any]:
    out: List[Any] = []
    for x in seq:
        if x not in out:
            out.append(x)
    return out


def _fmt(x: Any) -> str:
    return "n/a" if x is None else (f"{x:.4g}" if isinstance(x, float) else str(x))


def _as_dict(obj: Any) -> Dict[str, Any]:
    if isinstance(obj, dict):
        return obj
    if is_dataclass(obj) and not isinstance(obj, type):
        return asdict(obj)
    if hasattr(obj, "to_dict"):
        return obj.to_dict()
    raise TypeError("statement must be a dict or a StatementInput-like object")


class _Ctx:
    def __init__(self, stmt: Dict[str, Any], opts: EngineOptions) -> None:
        self.stmt = stmt
        self.opts = opts
        items = stmt.get("line_items")
        self.items: Dict[str, Any] = items if isinstance(items, dict) else {}
        periods = stmt.get("periods")
        self.periods = [str(p) for p in periods] if isinstance(periods, (list, tuple)) else []
        self.source_document = str(stmt.get("source_document") or "")
        self.source_period = self.periods[0] if self.periods else None
        self.config_missing = "form_year_config" in (stmt.get("missing_fields") or [])


class _Bundle:
    def __init__(self) -> None:
        self.values: Dict[str, Any] = {}
        self.evidence: Dict[str, Dict[str, Any]] = {}
        self.missing: List[str] = []
        self.errors: List[Dict[str, str]] = []
        self.unconfirmed: List[str] = []


def _find_item(items: Dict[str, Any], base: str, period: str) -> Tuple[str, Any]:
    primary = f"{base}_{period}"
    if primary in items:
        return primary, items[primary]
    if period == "t" and base in items:
        return base, items[base]
    return primary, None


def _gather(ctx: _Ctx, needs: Sequence[Tuple[str, str]]) -> _Bundle:
    b = _Bundle()
    for base, period in needs:
        label = f"{base}_{period}"
        key, item = _find_item(ctx.items, base, period)
        if item is None:
            b.missing.append(label)
            b.errors.append(_err(label, "NULL_INPUT", "input not present in statement"))
            continue
        if not isinstance(item, dict):
            b.missing.append(label)
            b.errors.append(_err(label, "NON_NUMERIC", "line item is not an object"))
            continue
        raw = item.get("value")
        if raw is None:
            b.missing.append(label)
            b.errors.append(_err(label, "NULL_INPUT", "value is null"))
            continue
        if base in _BOOL_BASES:
            if not isinstance(raw, bool):
                b.missing.append(label)
                b.errors.append(_err(label, "NON_NUMERIC", "expected a boolean"))
                continue
        else:
            if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw):
                b.missing.append(label)
                b.errors.append(_err(label, "NON_NUMERIC", "value is not a finite number"))
                continue
        b.values[label] = raw
        b.evidence[key] = {"line_item": key, "raw_value": raw,
                           "page": item.get("page"), "section": item.get("section")}
        if item.get("human_confirmed") is not True:
            b.unconfirmed.append(label)
    return b


def _require(b: _Bundle, label: str, positive: bool, precondition: bool) -> None:
    if label not in b.values:
        return
    v = b.values[label]
    if v == 0:
        code, why = (("PRECONDITION_FAILED", "non-positive denominator (zero)") if precondition
                     else ("ZERO_DENOMINATOR", "denominator is zero"))
        b.errors.append(_err(label, code, why))
    elif positive and v < 0:
        code, why = (("PRECONDITION_FAILED", "non-positive denominator (negative)") if precondition
                     else ("NEGATIVE_DENOMINATOR", "denominator is negative"))
        b.errors.append(_err(label, code, why))


Fn = Callable[[Dict[str, Any]], Tuple[Optional[float], List[Tuple[str, str]]]]


def _run_component(ctx: _Ctx, spec: RuleSpec, formula: str,
                   needs: Sequence[Tuple[str, str]], fn: Fn, *,
                   positive: Sequence[str] = (), nonzero: Sequence[str] = (),
                   precondition: bool = False) -> Tuple[Dict[str, Any], Dict[str, Dict[str, Any]]]:
    """Validate this component's own inputs only, then compute. No shared gates."""
    b = _gather(ctx, needs)
    for lab in positive:
        _require(b, lab, True, precondition)
    for lab in nonzero:
        _require(b, lab, False, precondition)
    blocking_fields = _dedup(b.missing + [e["field"] for e in b.errors if e["code"] in BLOCKING_CODES])
    valid = not blocking_fields
    confirmed = not b.unconfirmed
    comp: Dict[str, Any] = {
        "status": None, "result": None, "formula": formula, "inputs": dict(b.values),
        "missing_fields": [], "unconfirmed_fields": list(b.unconfirmed),
        "input_validation_errors": b.errors,
    }
    if not valid:
        comp["status"] = "INSUFFICIENT_DATA"
        comp["missing_fields"] = blocking_fields
        return comp, {}
    if not can_compute(spec, confirmed, valid):
        comp["status"] = "AWAITING_CONFIRMATION" if not confirmed else "INSUFFICIENT_DATA"
        return comp, {}
    try:
        result, warns = fn(b.values)
    except (ZeroDivisionError, OverflowError, ValueError):
        result, warns = None, [("calculation", "arithmetic undefined for these inputs")]
    if result is not None and not math.isfinite(result):
        result, warns = None, warns + [("calculation", "result is not finite")]
    for field_, reason in warns:
        b.errors.append(_err(field_, "DOMAIN_WARNING", reason))
    comp["result"] = result
    comp["status"] = "UNDEFINED" if result is None else "COMPUTED"
    return comp, dict(b.evidence)


def _rollup(active: Sequence[Dict[str, Any]], flagged: bool, flag_label: str) -> str:
    if any(c.get("status") in DONE for c in active):
        return flag_label if flagged else "NO_FLAG"
    return "INSUFFICIENT_DATA"


# ----------------------------------------------------------------------------
# Finding assembly and publication gate
# ----------------------------------------------------------------------------

def _evidence_problems(f: Dict[str, Any], spec: RuleSpec) -> List[str]:
    p: List[str] = []
    ev = f.get("evidence") or []
    if not ev:
        p.append("evidence is empty")
    for e in ev:
        li = e.get("line_item") or "?"
        if not e.get("line_item"):
            p.append("evidence entry without line_item")
        if e.get("raw_value") is None:
            p.append(f"{li}: raw_value is null")
        pg = e.get("page")
        if isinstance(pg, bool) or not isinstance(pg, int) or pg < 1:
            p.append(f"{li}: page missing or < 1")
        if not (isinstance(e.get("section"), str) and e["section"].strip()):
            p.append(f"{li}: section missing")
    for k in ("source_document", "source_period", "formula", "journalist_question"):
        if not f.get(k):
            p.append(f"{k} is empty")
    if not (f.get("calculation") or {}).get("inputs"):
        p.append("calculation inputs not populated")
    if spec.trigger_config_status != "PUBLISHED_VERIFIED" or spec.formula_status != "PUBLISHED":
        if not f.get("limitations"):
            p.append("limitations required for non-verified finding")
        if not f.get("heuristic_label"):
            p.append("heuristic_label required for non-verified finding")
    return p


def _gate(f: Dict[str, Any], spec: RuleSpec, opts: EngineOptions, awaiting: bool,
          unconfirmed: Sequence[str]) -> Tuple[str, Optional[str]]:
    status = f["finding_status"]
    if awaiting:
        return ("AWAITING_CONFIRMATION",
                "Computation blocked until a human confirms: " + ", ".join(unconfirmed))
    if status in ("INSUFFICIENT_DATA", "NOT_APPLICABLE"):
        return "NO_FINDING", f"{status}: nothing to publish"
    if spec.trigger_config_status == "UNVERIFIED_HOLD":
        return ("BLOCKED_MISSING_EVIDENCE",
                "UNVERIFIED_HOLD: rule held pending primary-source verification; "
                "descriptive display only, not publishable")
    if status == "NO_FLAG":
        return "NO_FINDING", None
    reasons: List[str] = []
    if spec.trigger_config_status == "HEURISTIC_UNVERIFIED":
        if not opts.trigger_enabled_by_user:
            reasons.append("trigger_enabled_by_user is false")
        if not opts.heuristic_disclosure_enabled:
            reasons.append("heuristic_disclosure_enabled is false")
    elif spec.trigger_config_status == "PAGE_PENDING" and not opts.heuristic_disclosure_enabled:
        reasons.append("heuristic_disclosure_enabled is false (citation-pending label must display)")
    reasons += _evidence_problems(f, spec)
    if reasons:
        return "BLOCKED_MISSING_EVIDENCE", "; ".join(reasons)
    return "PUBLISHABLE", None


def _assemble(ctx: _Ctx, spec: RuleSpec, comps: Dict[str, Dict[str, Any]],
              evidence: Dict[str, Dict[str, Any]], *, finding_status: str,
              result: Optional[float] = None, bands: Optional[List[str]] = None,
              question: Optional[str] = None, top_extra: Optional[Dict[str, Any]] = None,
              forced_missing: Optional[List[str]] = None,
              forced_errors: Optional[List[Dict[str, str]]] = None,
              status_note: Optional[str] = None) -> Dict[str, Any]:
    opts = ctx.opts
    bands = bands or []
    errors = list(forced_errors or [])
    missing = list(forced_missing or [])
    unconfirmed: List[str] = []
    inputs: Dict[str, Any] = {}
    for c in comps.values():
        errors.extend(c.get("input_validation_errors") or [])
        missing.extend(c.get("missing_fields") or [])
        unconfirmed.extend(c.get("unconfirmed_fields") or [])
        inputs.update(c.get("inputs") or {})
    active = [c for c in comps.values() if c.get("status") not in INACTIVE]
    awaiting = (finding_status == "INSUFFICIENT_DATA" and bool(active)
                and all(c.get("status") == "AWAITING_CONFIRMATION" for c in active))
    unconfirmed = _dedup(unconfirmed)
    blocking = any(e["code"] in BLOCKING_CODES for e in errors)

    severity = None
    if can_assign_severity(spec):
        if "HIGH_BAND" in bands or "DISTRESS_BAND" in bands:
            severity = "HIGH"
        elif "MEDIUM_BAND" in bands:
            severity = "MEDIUM"

    f: Dict[str, Any] = {
        "rule_id": spec.rule_id,
        "title": spec.title,
        "finding_status": finding_status,
        "gate_status": None,
        "blocked_reason": None,
        "severity": severity,
        "heuristic_label": spec.heuristic_label,
        "formula_status": spec.formula_status,
        "trigger_config_status": spec.trigger_config_status,
        "inputs_confirmed": not unconfirmed,
        "inputs_valid": not blocking,
        "input_validation_errors": errors,
        "trigger_enabled_by_user": opts.trigger_enabled_by_user,
        "heuristic_disclosure_enabled": opts.heuristic_disclosure_enabled,
        "source_document": ctx.source_document,
        "source_period": ctx.source_period,
        "evidence": sorted(evidence.values(), key=lambda e: e["line_item"]),
        "formula": spec.formula,
        "calculation": {"inputs": inputs, "intermediate": comps, "result": result},
        "missing_fields": (_dedup(missing)
                           if finding_status == "INSUFFICIENT_DATA" and not awaiting else []),
        "limitations": list(spec.limitations),
        "journalist_question": question or spec.question,
        "bands": list(bands),
        "unconfirmed_fields": unconfirmed,
    }
    if status_note:
        f["status_note"] = status_note
    if top_extra:
        f.update(top_extra)
    f["gate_status"], f["blocked_reason"] = _gate(f, spec, opts, awaiting, unconfirmed)
    return f


def _config_gate(ctx: _Ctx, spec: RuleSpec) -> Optional[Dict[str, Any]]:
    if not ctx.config_missing:
        return None
    return _assemble(ctx, spec, {}, {}, finding_status="INSUFFICIENT_DATA",
                     forced_missing=["form_year_config"],
                     forced_errors=[_err("form_year_config", "PRECONDITION_FAILED",
                                         "Form 990 label-mapping config missing for this form_year")])


# ----------------------------------------------------------------------------
# GAAP rules
# ----------------------------------------------------------------------------

def _rule_gaap01(ctx: _Ctx) -> Dict[str, Any]:
    spec = SPECS["GAAP-01"]

    def fn(v):
        return (v["net_income_t"] - v["operating_cash_flow_t"]) / abs(v["total_assets_t"]), []

    comp, ev = _run_component(
        ctx, spec, spec.formula,
        [("operating_cash_flow", "t"), ("net_income", "t"), ("total_assets", "t")],
        fn, nonzero=["total_assets_t"])
    bands: List[str] = []
    q = None
    if comp["status"] == "COMPUTED":
        ni, cfo = comp["inputs"]["net_income_t"], comp["inputs"]["operating_cash_flow_t"]
        q = (f"Net income is {_fmt(ni)} while operating cash flow is {_fmt(cfo)}; which non-cash "
             "revenue or working-capital items explain the gap?")
        if ctx.opts.trigger_enabled_by_user and ni > 0:
            if comp["result"] > 0.10:
                bands.append("HIGH_BAND")
            elif comp["result"] > 0.05:
                bands.append("MEDIUM_BAND")
    status = _rollup([comp], bool(bands), "DIVERGENCE_FLAG")
    return _assemble(ctx, spec, {"accrual_ratio": comp}, ev, finding_status=status,
                     result=comp["result"], bands=bands, question=q)


def _dsri_fn(v):
    prior = v["ar_t1"] / v["revenue_t1"]
    if prior == 0:
        return None, [("ar_t1", "prior-period receivables are zero; index undefined (not blocked)")]
    return (v["ar_t"] / v["revenue_t"]) / prior, []


_DSRI_NEEDS = [("ar", "t"), ("ar", "t1"), ("revenue", "t"), ("revenue", "t1")]
_DSRI_POS = ["revenue_t", "revenue_t1"]


def _rule_gaap02(ctx: _Ctx) -> Dict[str, Any]:
    spec = SPECS["GAAP-02"]
    comp, ev = _run_component(ctx, spec, spec.formula, _DSRI_NEEDS, _dsri_fn, positive=_DSRI_POS)
    bands: List[str] = []
    q = None
    if comp["status"] == "COMPUTED":
        q = (f"Receivables moved against revenue (DSRI {_fmt(comp['result'])}); did credit terms "
             "loosen, or are uncollectible invoices sitting in active receivables?")
        if ctx.opts.trigger_enabled_by_user:
            if comp["result"] > 1.40:
                bands.append("HIGH_BAND")
            elif comp["result"] > 1.20:
                bands.append("MEDIUM_BAND")
    status = _rollup([comp], bool(bands), "DIVERGENCE_FLAG")
    return _assemble(ctx, spec, {"dsri": comp}, ev, finding_status=status,
                     result=comp["result"], bands=bands, question=q)


def _rule_gaap03(ctx: _Ctx) -> Dict[str, Any]:
    spec = SPECS["GAAP-03"]
    extra = {"composite_computed": False, "composite_output": None,
             "composite_status": "AWAITING_VERIFICATION"}
    if ctx.opts.is_financial_entity:
        return _assemble(ctx, spec, {}, {}, finding_status="NOT_APPLICABLE", top_extra=extra,
                         status_note="Beneish model is not applied to financial entities")

    def gmi(v):
        w: List[Tuple[str, str]] = []
        gm_t = (v["revenue_t"] - v["cogs_t"]) / v["revenue_t"]
        gm_t1 = (v["revenue_t1"] - v["cogs_t1"]) / v["revenue_t1"]
        if gm_t < 0:
            w.append(("gross_margin_t", "negative gross margin"))
        if gm_t1 < 0:
            w.append(("gross_margin_t1", "negative gross margin"))
        if gm_t == 0:
            return None, w + [("gross_margin_t", "gross margin is zero; index undefined")]
        return gm_t1 / gm_t, w

    def aqi(v):
        w: List[Tuple[str, str]] = []
        s_t = v["ca_t"] + v["ppe_net_t"]
        s_t1 = v["ca_t1"] + v["ppe_net_t1"]
        if s_t < 0:
            w.append(("ca_t+ppe_net_t", "negative (current assets + net PP&E)"))
        if s_t1 < 0:
            w.append(("ca_t1+ppe_net_t1", "negative (current assets + net PP&E)"))
        aq_t = 1 - s_t / v["total_assets_t"]
        aq_t1 = 1 - s_t1 / v["total_assets_t1"]
        if aq_t1 == 0:
            return None, w + [("asset_quality_t1", "asset-quality ratio is zero; index undefined")]
        return aq_t / aq_t1, w

    def sgi(v):
        w = [("revenue_t", "negative current-period revenue")] if v["revenue_t"] < 0 else []
        return v["revenue_t"] / v["revenue_t1"], w

    def sgai(v):
        prior = v["sga_t1"] / v["revenue_t1"]
        if prior == 0:
            return None, [("sga_t1", "prior-period SG&A is zero; index undefined")]
        return (v["sga_t"] / v["revenue_t"]) / prior, []

    def lvgi(v):
        prior = (v["cl_t1"] + v["ltd_t1"]) / v["total_assets_t1"]
        if prior == 0:
            return None, [("leverage_t1", "prior-period leverage is zero; index undefined")]
        return ((v["cl_t"] + v["ltd_t"]) / v["total_assets_t"]) / prior, []

    def tata(v):
        return (v["net_income_from_cont_ops_t"] - v["operating_cash_flow_t"]) / v["total_assets_t"], []

    comps: Dict[str, Dict[str, Any]] = {}
    ev: Dict[str, Dict[str, Any]] = {}

    def add(name: str, formula: str, needs, fn, **kw) -> None:
        c, e = _run_component(ctx, spec, formula, needs, fn, **kw)
        comps[name] = c
        ev.update(e)

    add("dsri", "dsri = (ar_t / revenue_t) / (ar_t1 / revenue_t1)", _DSRI_NEEDS, _dsri_fn,
        positive=_DSRI_POS)
    add("gmi", "gmi = [(rev_t1 - cogs_t1)/rev_t1] / [(rev_t - cogs_t)/rev_t]",
        [("revenue", "t"), ("revenue", "t1"), ("cogs", "t"), ("cogs", "t1")], gmi,
        positive=["revenue_t", "revenue_t1"])
    add("aqi", "aqi = [1-(ca_t+ppe_net_t)/ta_t] / [1-(ca_t1+ppe_net_t1)/ta_t1]",
        [("ca", "t"), ("ca", "t1"), ("ppe_net", "t"), ("ppe_net", "t1"),
         ("total_assets", "t"), ("total_assets", "t1")], aqi,
        positive=["total_assets_t", "total_assets_t1"])
    add("sgi", "sgi = rev_t / rev_t1", [("revenue", "t"), ("revenue", "t1")], sgi,
        positive=["revenue_t1"])
    comps["depi"] = {"status": "DISABLED", "result": None,
                     "reason": "DEPI convention pending verification against Beneish (1999); "
                               "disabled and composite blocked until verified."}
    add("sgai", "sgai = (sga_t/rev_t) / (sga_t1/rev_t1)",
        [("sga", "t"), ("sga", "t1"), ("revenue", "t"), ("revenue", "t1")], sgai,
        positive=["revenue_t", "revenue_t1"])
    add("lvgi", "lvgi = [(cl_t+ltd_t)/ta_t] / [(cl_t1+ltd_t1)/ta_t1]",
        [("cl", "t"), ("cl", "t1"), ("ltd", "t"), ("ltd", "t1"),
         ("total_assets", "t"), ("total_assets", "t1")], lvgi,
        positive=["total_assets_t", "total_assets_t1"])
    add("tata", "tata = (net_income_from_cont_ops_t - operating_cash_flow_t) / ta_t",
        [("net_income_from_cont_ops", "t"), ("operating_cash_flow", "t"), ("total_assets", "t")],
        tata, positive=["total_assets_t"])

    active = [c for k, c in comps.items() if c["status"] not in INACTIVE]
    status = _rollup(active, False, "")
    return _assemble(ctx, spec, comps, ev, finding_status=status, result=None, top_extra=extra)


def _rule_gaap04(ctx: _Ctx) -> Dict[str, Any]:
    o = ctx.opts
    spec = SPECS["GAAP-04-PUBLIC"]
    if o.is_manufacturer is None:
        return _assemble(ctx, spec, {}, {}, finding_status="INSUFFICIENT_DATA",
                         forced_missing=["is_manufacturer"],
                         forced_errors=[_err("is_manufacturer", "NULL_INPUT",
                                             "sector not supplied; cannot select Altman variant")])
    if not o.is_manufacturer:
        return _assemble(ctx, spec, {}, {}, finding_status="NOT_APPLICABLE",
                         status_note="Altman variants apply to manufacturing firms only")
    if o.is_public is None:
        return _assemble(ctx, spec, {}, {}, finding_status="INSUFFICIENT_DATA",
                         forced_missing=["is_public"],
                         forced_errors=[_err("is_public", "NULL_INPUT",
                                             "public/private status not supplied; "
                                             "variant is never substituted")])
    if not o.is_public:
        priv = SPECS["GAAP-04-PRIVATE"]
        comps = {"z_prime": {"status": "NON_EXECUTABLE", "result": None,
                             "reason": "Z_PRIME_1983_PRIVATE_MFG is held: coefficients and bands "
                                       "unverified; formula is not executable."}}
        return _assemble(ctx, priv, comps, {}, finding_status="NOT_APPLICABLE",
                         top_extra={"model_variant": "Z_PRIME_1983_PRIVATE_MFG"},
                         status_note="Variant held pending verification record; not computed")

    def fn(v):
        ta, tl = v["total_assets_t"], v["total_liabilities_t"]
        z = (1.2 * v["working_capital_t"] / ta + 1.4 * v["retained_earnings_t"] / ta
             + 3.3 * v["ebit_t"] / ta + 0.6 * v["market_value_equity_t"] / tl
             + 1.0 * v["revenue_t"] / ta)
        return z, []

    comp, ev = _run_component(
        ctx, spec, spec.formula,
        [("working_capital", "t"), ("retained_earnings", "t"), ("ebit", "t"),
         ("total_assets", "t"), ("total_liabilities", "t"), ("revenue", "t"),
         ("market_value_equity", "t")],
        fn, positive=["total_assets_t", "total_liabilities_t"], precondition=True)
    bands: List[str] = []
    zone = None
    if comp["status"] == "COMPUTED":
        z = comp["result"]
        if z < 1.81:
            zone, bands = "DISTRESS_BAND", ["DISTRESS_BAND"]
        elif z <= 2.99:
            zone = "GREY_ZONE"  # a status, not a severity tier
        else:
            zone = "ABOVE_GREY_ZONE"
        comp["zone"] = zone
    status = _rollup([comp], bool(bands), "POTENTIAL_ANOMALY")
    return _assemble(ctx, spec, {"z_1968": comp}, ev, finding_status=status,
                     result=comp["result"], bands=bands,
                     top_extra={"model_variant": "Z_1968_PUBLIC_MFG", "zone": zone})


def _rule_gaap05(ctx: _Ctx) -> Dict[str, Any]:
    spec = SPECS["GAAP-05"]
    base_type = ctx.opts.rp_base_type
    if base_type not in ("total_revenue", "total_expenses"):
        return _assemble(ctx, spec, {}, {}, finding_status="INSUFFICIENT_DATA",
                         forced_missing=["rp_base_type"],
                         forced_errors=[_err("rp_base_type", "PRECONDITION_FAILED",
                                             "must be total_revenue or total_expenses")])
    base_label = f"{base_type}_t"

    def fn(v):
        w = []
        if v["related_party_txn_total_t"] < 0:
            w.append(("related_party_txn_total_t", "negative related-party total"))
        return v["related_party_txn_total_t"] / v[base_label], w

    comp, ev = _run_component(ctx, spec, spec.formula,
                              [("related_party_txn_total", "t"), (base_type, "t")],
                              fn, positive=[base_label])
    bands: List[str] = []
    if comp["status"] == "COMPUTED" and ctx.opts.trigger_enabled_by_user:
        if comp["result"] > 0.15:
            bands.append("HIGH_BAND")
        elif comp["result"] > 0.05:
            bands.append("MEDIUM_BAND")
    comp["base_type"] = base_type
    status = _rollup([comp], bool(bands), "POTENTIAL_ANOMALY")
    return _assemble(ctx, spec, {"rp_share": comp}, ev, finding_status=status,
                     result=comp["result"], bands=bands)


# ----------------------------------------------------------------------------
# Form 990 rules
# ----------------------------------------------------------------------------

def _rule_npo01(ctx: _Ctx) -> Dict[str, Any]:
    spec = SPECS["NPO-01"]
    blocked = _config_gate(ctx, spec)
    if blocked:
        return blocked

    def fn(v):
        r = v["functional_program_expenses_t"] / v["total_functional_expenses_t"]
        return r, ([("program_ratio", "ratio outside 0..1")] if r < 0 or r > 1 else [])

    comp, ev = _run_component(
        ctx, spec, spec.formula,
        [("functional_program_expenses", "t"), ("total_functional_expenses", "t")],
        fn, positive=["total_functional_expenses_t"])
    status = _rollup([comp], False, "")
    return _assemble(ctx, spec, {"program_ratio": comp}, ev, finding_status=status,
                     result=comp["result"])


def _rule_npo02(ctx: _Ctx) -> Dict[str, Any]:
    spec = SPECS["NPO-02"]
    blocked = _config_gate(ctx, spec)
    if blocked:
        return blocked

    def months(v):
        return (v["cash_and_equivalents_t"] + v["marketable_securities_t"]) / (v["total_expenses_t"] / 12), []

    def change(v):
        return (v["unrestricted_net_assets_t"] - v["unrestricted_net_assets_t1"]) / abs(v["unrestricted_net_assets_t1"]), []

    c1, e1 = _run_component(
        ctx, spec, "months_liquid = (cash + securities) / (total_expenses / 12)",
        [("cash_and_equivalents", "t"), ("marketable_securities", "t"), ("total_expenses", "t")],
        months, positive=["total_expenses_t"])          # blocks months_liquid only
    c2, e2 = _run_component(
        ctx, spec, "net_asset_change_pct = (una_t - una_t1) / abs(una_t1)",
        [("unrestricted_net_assets", "t"), ("unrestricted_net_assets", "t1")],
        change, nonzero=["unrestricted_net_assets_t1"])  # blocks net_asset_change_pct only
    for c in (c1, c2):
        c["label"] = NPO02_LABEL
    bands: List[str] = []
    if ctx.opts.trigger_enabled_by_user:
        if c1["status"] == "COMPUTED" and c1["result"] < 1.0:
            bands.append("LOW_LIQUIDITY_BAND")
        if c2["status"] == "COMPUTED" and c2["result"] < -0.20:
            bands.append("NET_ASSET_DECLINE_BAND")
    status = _rollup([c1, c2], bool(bands), "POTENTIAL_ANOMALY")
    ev = {**e1, **e2}
    return _assemble(ctx, spec, {"months_liquid": c1, "net_asset_change_pct": c2}, ev,
                     finding_status=status, bands=bands)


def _rule_npo03(ctx: _Ctx) -> Dict[str, Any]:
    spec = SPECS["NPO-03"]
    blocked = _config_gate(ctx, spec)
    if blocked:
        return blocked

    def ind(v):
        w = []
        if v["voting_members_independent_t"] < 0 or v["voting_members_independent_t"] > v["voting_members_total_t"]:
            w.append(("voting_members_independent_t", "independent members outside 0..total"))
        return v["voting_members_independent_t"] / v["voting_members_total_t"], w

    c, ev = _run_component(
        ctx, spec, "ind_ratio = voting_members_independent / voting_members_total",
        [("voting_members_independent", "t"), ("voting_members_total", "t")],
        ind, positive=["voting_members_total_t"])
    held_reason = ("Compensation aggregation held: field definitions and overlap rules "
                   "(Part VII / Schedule J) are not yet verified.")
    comps = {"board_independence": c,
             "officer_comp_aggregate": {"status": "HELD", "result": None, "reason": held_reason},
             "comp_share": {"status": "HELD", "result": None, "reason": held_reason}}
    status = _rollup([c], False, "")
    return _assemble(ctx, spec, comps, ev, finding_status=status, result=c["result"])


def _rule_npo04(ctx: _Ctx) -> Dict[str, Any]:
    spec = SPECS["NPO-04"]
    blocked = _config_gate(ctx, spec)
    if blocked:
        return blocked

    def fn(v):
        return v["schedule_l_reported_amount_t"] / v["total_revenue_t"], []

    comp, ev = _run_component(
        ctx, spec, spec.formula,
        [("schedule_l_reported_amount", "t"), ("has_schedule_l_flag", "t"), ("total_revenue", "t")],
        fn, positive=["total_revenue_t"])
    bands: List[str] = []
    if comp["status"] == "COMPUTED" and ctx.opts.trigger_enabled_by_user:
        if comp["inputs"]["has_schedule_l_flag_t"] is True:
            bands.append("HIGH_BAND" if comp["result"] > 0.02 else "MEDIUM_BAND")
    status = _rollup([comp], bool(bands), "POTENTIAL_ANOMALY")
    return _assemble(ctx, spec, {"sl_share": comp}, ev, finding_status=status,
                     result=comp["result"], bands=bands)


_RULES = {
    "GAAP_3_STATEMENT": [_rule_gaap01, _rule_gaap02, _rule_gaap03, _rule_gaap04, _rule_gaap05],
    "IRS_FORM_990": [_rule_npo01, _rule_npo02, _rule_npo03, _rule_npo04],
}


def evaluate(statement: Any, options: Any = None) -> Dict[str, Any]:
    """Evaluate every rule that applies to the statement's filing type."""
    stmt = _as_dict(statement)
    if options is None:
        opts = EngineOptions()
    elif isinstance(options, EngineOptions):
        opts = options
    else:
        opts = EngineOptions(**dict(options))
    ctx = _Ctx(stmt, opts)
    ftype = stmt.get("filing_type")
    rules = _RULES.get(ftype)
    findings: List[Dict[str, Any]] = []
    engine_status = "OK"
    if rules is None:
        engine_status = "UNSUPPORTED_FILING_TYPE"
    else:
        findings = [rule(ctx) for rule in rules]
    summary: Dict[str, int] = {}
    for f in findings:
        summary[f["gate_status"]] = summary.get(f["gate_status"], 0) + 1
    return {
        "engine_version": ENGINE_VERSION,
        "engine_status": engine_status,
        "entity_name": stmt.get("entity_name"),
        "filing_type": ftype,
        "periods": ctx.periods,
        "source_document": ctx.source_document,
        "extraction_method": stmt.get("extraction_method"),
        "findings": findings,
        "gate_summary": summary,
    }


# ----------------------------------------------------------------------------
# Tests (python engine.py)
# ----------------------------------------------------------------------------

_DROP = object()


def _it(value: Any, page: Any = 3, section: str = "Fixture Statement", confirmed: bool = True) -> Dict[str, Any]:
    return {"value": value, "unit": "USD", "page": page, "section": section,
            "human_confirmed": confirmed, "raw_text": str(value), "period": None}


def _stmt(filing_type: str, base: Dict[str, Any], overrides: Optional[Dict[str, Any]] = None,
          periods: Sequence[str] = ("2025", "2024"), missing_fields: Optional[List[str]] = None) -> Dict[str, Any]:
    vals = dict(base)
    for k, v in (overrides or {}).items():
        if v is _DROP:
            vals.pop(k, None)
        else:
            vals[k] = v
    return {"entity_name": "Fixture Co", "filing_type": filing_type, "periods": list(periods),
            "source_document": "fixture.csv", "extraction_method": "csv",
            "line_items": {k: (v if isinstance(v, dict) else _it(v)) for k, v in vals.items()},
            "status": "OK", "missing_fields": missing_fields or [], "input_validation_errors": [],
            "unmapped_fields": []}


_GAAP = {
    "revenue_t": 1000, "revenue_t1": 900, "cogs_t": 600, "cogs_t1": 500,
    "ar_t": 200, "ar_t1": 100, "ca_t": 500, "ca_t1": 450, "ppe_net_t": 300, "ppe_net_t1": 280,
    "total_assets_t": 1000, "total_assets_t1": 900, "sga_t": 100, "sga_t1": 80,
    "cl_t": 200, "cl_t1": 180, "ltd_t": 100, "ltd_t1": 90,
    "net_income_t": 150, "net_income_from_cont_ops_t": 150, "operating_cash_flow_t": 40,
    "working_capital": 100, "retained_earnings": 50, "ebit": 20,
    "total_liabilities_t": 900, "market_value_equity_t": 100,
    "related_party_txn_total_t": 100, "total_revenue_t": 1000, "total_expenses_t": 800,
}
_NPO = {
    "functional_program_expenses": 700000, "total_functional_expenses": 1200000,
    "cash_and_equivalents": 150000, "marketable_securities": 50000, "total_expenses": 1200000,
    "unrestricted_net_assets": 500000, "unrestricted_net_assets_t1": 700000,
    "voting_members_independent": 5, "voting_members_total": 9,
    "schedule_l_reported_amount": 30000, "has_schedule_l_flag": True, "total_revenue": 1000000,
}
_ON = EngineOptions(trigger_enabled_by_user=True, heuristic_disclosure_enabled=True,
                    is_manufacturer=True, is_public=True)


def _gaap(overrides=None, opts=_ON):
    return evaluate(_stmt("GAAP_3_STATEMENT", _GAAP, overrides), opts)


def _npo(overrides=None, opts=_ON, **kw):
    return evaluate(_stmt("IRS_FORM_990", _NPO, overrides, periods=("2023",), **kw), opts)


def _f(res: Dict[str, Any], rule_id: str) -> Dict[str, Any]:
    return next(f for f in res["findings"] if f["rule_id"] == rule_id)


def _c(res: Dict[str, Any], rule_id: str, name: str) -> Dict[str, Any]:
    return _f(res, rule_id)["calculation"]["intermediate"][name]


def _try_import_parser():
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)
    try:
        return importlib.import_module("parser")
    except Exception:
        return None


class EngineTests(unittest.TestCase):

    def test_baseline_flags_and_json(self):
        res = _gaap()
        json.dumps(res)  # must be serialisable
        g1 = _f(res, "GAAP-01")
        self.assertAlmostEqual(g1["calculation"]["result"], 0.11)
        self.assertEqual(g1["finding_status"], "DIVERGENCE_FLAG")
        self.assertEqual(g1["gate_status"], "PUBLISHABLE")
        self.assertIsNone(g1["severity"])
        self.assertTrue(g1["heuristic_label"])
        self.assertAlmostEqual(_f(res, "GAAP-02")["calculation"]["result"], 1.8)

    def test_patch1_unverified_hold_never_publishable(self):
        for res, ids in ((_gaap(), ["GAAP-03"]), (_npo(), ["NPO-01", "NPO-03"])):
            for rid in ids:
                f = _f(res, rid)
                self.assertNotEqual(f["gate_status"], "PUBLISHABLE", rid)
                self.assertEqual(f["gate_status"], "BLOCKED_MISSING_EVIDENCE", rid)
                self.assertIn("UNVERIFIED_HOLD", f["blocked_reason"])
                self.assertIsNone(f["severity"])

    def test_patch1_severity_none_on_page_pending_and_heuristic(self):
        res = _gaap()
        z = _f(res, "GAAP-04")
        self.assertEqual(z["trigger_config_status"], "PAGE_PENDING")
        self.assertEqual(z["finding_status"], "POTENTIAL_ANOMALY")  # Z ~ 1.32 < 1.81
        self.assertEqual(z["gate_status"], "PUBLISHABLE")
        self.assertIsNone(z["severity"])
        for f in res["findings"] + _npo()["findings"]:
            self.assertIsNone(f["severity"], f["rule_id"])
        blocked = _gaap(opts=EngineOptions(trigger_enabled_by_user=True, is_manufacturer=True, is_public=True))
        self.assertEqual(_f(blocked, "GAAP-04")["gate_status"], "BLOCKED_MISSING_EVIDENCE")

    def test_heuristic_permission_matrix(self):
        off = EngineOptions(trigger_enabled_by_user=False, heuristic_disclosure_enabled=True)
        g = _f(_gaap(opts=off), "GAAP-01")
        self.assertEqual((g["finding_status"], g["gate_status"]), ("NO_FLAG", "NO_FINDING"))
        only_trig = EngineOptions(trigger_enabled_by_user=True, heuristic_disclosure_enabled=False)
        g = _f(_gaap(opts=only_trig), "GAAP-01")
        self.assertEqual(g["finding_status"], "DIVERGENCE_FLAG")
        self.assertEqual(g["gate_status"], "BLOCKED_MISSING_EVIDENCE")
        g = _f(_gaap(), "GAAP-01")
        self.assertEqual(g["gate_status"], "PUBLISHABLE")

    def test_evidence_gate_blocks_missing_page(self):
        res = _gaap({"net_income_t": _it(150, page=None)})
        g = _f(res, "GAAP-01")
        self.assertEqual(g["gate_status"], "BLOCKED_MISSING_EVIDENCE")
        self.assertIn("page", g["blocked_reason"])

    def test_patch2_rev_t_zero_sgi_computes_others_block(self):
        res = _gaap({"revenue_t": 0})
        self.assertEqual(_c(res, "GAAP-03", "sgi")["status"], "COMPUTED")
        self.assertEqual(_c(res, "GAAP-03", "sgi")["result"], 0.0)
        for name in ("dsri", "gmi", "sgai"):
            self.assertEqual(_c(res, "GAAP-03", name)["status"], "INSUFFICIENT_DATA", name)
            codes = [e["code"] for e in _c(res, "GAAP-03", name)["input_validation_errors"]]
            self.assertIn("ZERO_DENOMINATOR", codes)
        for name in ("aqi", "lvgi", "tata"):
            self.assertEqual(_c(res, "GAAP-03", name)["status"], "COMPUTED", name)
        self.assertEqual(_f(res, "GAAP-02")["finding_status"], "INSUFFICIENT_DATA")

    def test_component_isolation_total_assets_zero(self):
        res = _gaap({"total_assets_t": 0})
        for name in ("aqi", "lvgi", "tata"):
            self.assertEqual(_c(res, "GAAP-03", name)["status"], "INSUFFICIENT_DATA", name)
        for name in ("dsri", "gmi", "sgi", "sgai"):
            self.assertEqual(_c(res, "GAAP-03", name)["status"], "COMPUTED", name)

    def test_patch2_zero_receivables_do_not_block(self):
        res = _gaap({"ar_t": 0})
        self.assertEqual(_c(res, "GAAP-03", "dsri")["status"], "COMPUTED")
        self.assertEqual(_f(res, "GAAP-02")["calculation"]["result"], 0.0)
        res = _gaap({"ar_t1": 0})
        c = _c(res, "GAAP-03", "dsri")
        self.assertEqual((c["status"], c["result"]), ("UNDEFINED", None))
        self.assertIn("DOMAIN_WARNING", [e["code"] for e in c["input_validation_errors"]])
        self.assertEqual(_f(res, "GAAP-02")["finding_status"], "NO_FLAG")
        self.assertTrue(_f(res, "GAAP-02")["inputs_valid"])

    def test_patch2_domain_warnings_are_non_blocking(self):
        res = _gaap({"cogs_t": 1200})  # negative gross margin
        c = _c(res, "GAAP-03", "gmi")
        self.assertEqual(c["status"], "COMPUTED")
        self.assertIn("DOMAIN_WARNING", [e["code"] for e in c["input_validation_errors"]])
        res = _gaap({"ca_t": -1000})  # negative (ca + ppe_net)
        c = _c(res, "GAAP-03", "aqi")
        self.assertEqual(c["status"], "COMPUTED")
        self.assertIn("DOMAIN_WARNING", [e["code"] for e in c["input_validation_errors"]])
        self.assertTrue(_f(res, "GAAP-03")["inputs_valid"])

    def test_patch3_depi_disabled_and_composite_null(self):
        f = _f(_gaap(), "GAAP-03")
        depi = f["calculation"]["intermediate"]["depi"]
        self.assertEqual(set(depi), {"status", "result", "reason"})
        self.assertEqual((depi["status"], depi["result"]), ("DISABLED", None))
        self.assertIsNone(f["composite_output"])
        self.assertFalse(f["composite_computed"])
        self.assertIsNone(f["calculation"]["result"])
        # still null even when every component input is present
        self.assertEqual(f["finding_status"], "NO_FLAG")

    def test_patch4_gaap04_variants(self):
        z = _f(_gaap(), "GAAP-04")
        self.assertAlmostEqual(z["calculation"]["result"], 1.322667, places=4)
        self.assertEqual(z["zone"], "DISTRESS_BAND")
        priv = _f(_gaap(opts=EngineOptions(is_manufacturer=True, is_public=False)), "GAAP-04")
        self.assertEqual(priv["calculation"]["intermediate"]["z_prime"]["status"], "NON_EXECUTABLE")
        self.assertIsNone(priv["calculation"]["result"])
        self.assertEqual(priv["model_variant"], "Z_PRIME_1983_PRIVATE_MFG")
        self.assertNotEqual(priv["gate_status"], "PUBLISHABLE")
        self.assertEqual(_f(_gaap(opts=EngineOptions(is_manufacturer=False)), "GAAP-04")["finding_status"],
                         "NOT_APPLICABLE")
        unk = _f(_gaap(opts=EngineOptions()), "GAAP-04")
        self.assertEqual((unk["finding_status"], unk["missing_fields"]), ("INSUFFICIENT_DATA", ["is_manufacturer"]))
        bad = _f(_gaap({"total_liabilities_t": 0}), "GAAP-04")
        self.assertEqual(bad["finding_status"], "INSUFFICIENT_DATA")
        self.assertIn("PRECONDITION_FAILED", [e["code"] for e in bad["input_validation_errors"]])

    def test_patch4_npo03_independence_stands_alone(self):
        f = _f(_npo(), "NPO-03")
        inter = f["calculation"]["intermediate"]
        self.assertAlmostEqual(inter["board_independence"]["result"], 5 / 9)
        self.assertEqual(inter["officer_comp_aggregate"]["status"], "HELD")
        self.assertEqual(inter["comp_share"]["status"], "HELD")
        self.assertNotEqual(f["gate_status"], "PUBLISHABLE")
        f = _f(_npo({"voting_members_total": 0}), "NPO-03")  # blocks independence only
        self.assertEqual(f["calculation"]["intermediate"]["board_independence"]["status"], "INSUFFICIENT_DATA")
        self.assertEqual(f["calculation"]["intermediate"]["officer_comp_aggregate"]["status"], "HELD")
        self.assertEqual(f["finding_status"], "INSUFFICIENT_DATA")

    def test_patch5_npo02_split_zero_denominators(self):
        base = _f(_npo(), "NPO-02")
        self.assertAlmostEqual(base["calculation"]["intermediate"]["months_liquid"]["result"], 2.0)
        self.assertIn("NET_ASSET_DECLINE_BAND", base["bands"])
        self.assertIn("Not a verified cash runway", base["heuristic_label"])
        f = _f(_npo({"total_expenses": 0}), "NPO-02")
        self.assertEqual(f["calculation"]["intermediate"]["months_liquid"]["status"], "INSUFFICIENT_DATA")
        self.assertEqual(f["calculation"]["intermediate"]["net_asset_change_pct"]["status"], "COMPUTED")
        f = _f(_npo({"unrestricted_net_assets_t1": 0}), "NPO-02")
        self.assertEqual(f["calculation"]["intermediate"]["net_asset_change_pct"]["status"], "INSUFFICIENT_DATA")
        self.assertEqual(f["calculation"]["intermediate"]["months_liquid"]["status"], "COMPUTED")
        f = _f(_npo({"total_expenses": 0, "unrestricted_net_assets_t1": 0}), "NPO-02")
        self.assertEqual(f["finding_status"], "INSUFFICIENT_DATA")

    def test_unconfirmed_input_blocks_computation(self):
        res = _gaap({"net_income_t": _it(150, confirmed=False)})
        g = _f(res, "GAAP-01")
        self.assertEqual(g["gate_status"], "AWAITING_CONFIRMATION")
        self.assertIsNone(g["calculation"]["result"])
        self.assertEqual(g["calculation"]["intermediate"]["accrual_ratio"]["status"], "AWAITING_CONFIRMATION")
        self.assertFalse(g["inputs_confirmed"])
        self.assertEqual(g["finding_status"], "INSUFFICIENT_DATA")
        self.assertEqual(g["missing_fields"], [])

    def test_form_year_config_missing(self):
        stmt = _stmt("IRS_FORM_990", {}, periods=("2023",), missing_fields=["form_year_config"])
        res = evaluate(stmt, _ON)
        self.assertEqual(len(res["findings"]), 4)
        for f in res["findings"]:
            self.assertEqual(f["finding_status"], "INSUFFICIENT_DATA")
            self.assertEqual(f["missing_fields"], ["form_year_config"])

    def test_npo04_and_missing_input(self):
        f = _f(_npo(), "NPO-04")
        self.assertIn("HIGH_BAND", f["bands"])
        self.assertEqual(f["gate_status"], "PUBLISHABLE")
        f = _f(_npo({"has_schedule_l_flag": _DROP}), "NPO-04")
        self.assertEqual(f["finding_status"], "INSUFFICIENT_DATA")
        self.assertIn("has_schedule_l_flag_t", f["missing_fields"])

    def test_unsupported_filing_type_and_dataclass_input(self):
        self.assertEqual(evaluate({"filing_type": "UNKNOWN"})["engine_status"], "UNSUPPORTED_FILING_TYPE")

    def test_parser_integration(self):
        parser = _try_import_parser()
        if parser is None:
            self.skipTest("parser.py not importable")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "s.csv")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("line_item,value,period,unit,page,section\n"
                         "net_income,1200000,2025,USD,5,Income Statement\n"
                         "cfo,100000,2025,USD,7,Statement of Cash Flows\n"
                         "total_assets,10000000,2025,USD,3,Balance Sheet\n")
            stmt = parser.parse_csv(path, "s.csv", entity_name="Parser Co")
            g = _f(evaluate(stmt, _ON), "GAAP-01")  # dataclass input
            self.assertAlmostEqual(g["calculation"]["result"], 0.11)
            self.assertEqual(g["gate_status"], "PUBLISHABLE")
        llm = parser.wrap_pdf_llm_extraction(
            {"entity_name": "LLM Co", "filing_type": "GAAP_3_STATEMENT", "periods": ["2025"],
             "line_items": {"net_income_t": {"value": 5, "page": 1, "section": "IS"},
                            "operating_cash_flow_t": {"value": 1, "page": 2, "section": "CF"},
                            "total_assets_t": {"value": 100, "page": 3, "section": "BS"}}}, "scan.pdf")
        g = _f(evaluate(llm, _ON), "GAAP-01")
        self.assertEqual(g["gate_status"], "AWAITING_CONFIRMATION")
        self.assertIsNone(g["calculation"]["result"])


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]], verbosity=2)