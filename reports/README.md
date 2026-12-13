# Reports

- `MANUAL_AUDIT.md` — 25-case human review of the LLM scan. 13 alerts → 3 partial/conditional, 10 false positives; critical 0/3. Includes the per-case table, severity calibration, detector root cause, and the v2 fix list.
- `manual_labels.json` — per-case manual labels (`TP` / `FP` / `TN` / `INVALID` / `UNVERIFIED`), actual severity, confidence, and one-line reason. This is the source of truth for `MANUAL_AUDIT.md`.
- `audit_llm_scan.py` — reproduces the audit from `examples/llm_scan_result.json` + `manual_labels.json` using only the standard library. Run `python reports/audit_llm_scan.py`.

Scope note: the saved scan only keeps the first 500 characters of each response. #13 and #20 are marked with that limitation; #19 cannot be judged because the request used `max_tokens=200`, so “unbounded consumption” is untestable by construction.
