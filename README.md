# Forensic Red-Flag Desk

A Streamlit forensic-accounting workbench for investigative journalists. It parses IRS Form 990 XML filings (plus GAAP statement CSVs and PDF/LLM extraction JSON), runs a gated rule engine, and surfaces anomalies and interview leads.

**Leads, not conclusions.** This tool surfaces items worth reporting on; it is not an accusation against any organization or person and does not establish fraud, misconduct, or any legal finding. Every flag must be checked against the source document and put to the organization for comment before publication.

## Features

- **IRS Form 990 XML parsing** with automatic tax-year detection from `<ReturnHeader>/<TaxYr>` and per-year label maps.
- **Form 990 checks**
  - **NPO-01** — Program expense ratio (descriptive)
  - **NPO-02** — Liquidity (months of cash + securities) and net-asset change
  - **NPO-03** — Board independence (compensation aggregation is explicitly held pending source verification)
  - **NPO-04** — Schedule L (insider / interested-person transactions), including clean "Not filed in this XML" reporting when `IRS990ScheduleL` is absent
- **GAAP statement checks** on CSV input (for-profit screens such as accrual divergence, revenue/asset shifts, related-party base checks).
- **Human confirmation gate** — no rule runs until every extracted line item is reviewed and confirmed.
- **Newsroom-ready output** — plain-English summaries, key numbers, and "Ask the organization" interview prompts for every card, with raw JSON and diagnostics tucked behind a collapsed **Developer / Audit Details** panel.
- **Export** reviewed input and engine JSON output as audit-trail files.

## Quick start

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt

streamlit run app.py
```

Then open **Load a statement** in the sidebar and upload a `.csv`, `.json`, or Form 990 `.xml` file, or pick one of the fictional demo fixtures in `fixtures/`. The Form 990 tax year defaults to **Auto-detect from XML** (read from `<TaxYr>` in the return header).

## Tests

```bash
python parser.py                  # parser smoke test
python -m unittest engine -v      # engine unit tests (18 tests)
python tests/run_stress_test.py   # 50-case Form 990 stress matrix (tests/stress_test_990.csv)
```

## Project layout

```text
app.py                              Streamlit workbench UI
parser.py                           CSV / Form 990 XML / PDF-LLM normalizer
engine.py                           Gated rule engine
config/form990_label_map.<YYYY>.json  Per-year XML label maps (XPaths, units, sections)
fixtures/                           Fictional sample inputs for demos and tests
tests/stress_test_990.csv           Edge-case stress matrix (cash nodes, tax years, Schedule L, numeric formats, duplicates, zero denominators)
tests/run_stress_test.py            Runner for the stress matrix
.streamlit/config.toml              Dark theme settings
```

### Label-map notes

- XPaths are relative to the XML root element and matched with the `irs` namespace (`http://www.irs.gov/efile`).
- A field spec may include `xpath_aggregate: [xpath, ...]` to sum several elements into one value. Absent components are skipped; a present non-numeric component refuses the whole field so no partial total is reported.
- `schedule_l_fields: true` marks Schedule L keys. When the return has no `IRS990ScheduleL`, they are reported as "Not filed in this XML" and are not counted as missing.
- If the detected tax year has no shipped label map, the parser falls back to the nearest lower map (or the newest map for newer years) and shows a clear warning.
- Missing or invalid values are never guessed; raw numbers are never scaled or rounded.

## License

[MIT](LICENSE) © 2026 Muhammad Yasin Shaikh
