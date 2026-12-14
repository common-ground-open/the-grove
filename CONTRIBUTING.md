# Contributing to The Grove

Contributions are welcome via GitHub Pull Requests. Every PR must pass `python3 verify.py` (or `python verify.py` on Windows) across Linux, macOS, and Windows.

## Scope & Curation

The Grove is a curated minimal reference app for shared work (`+ New seed`, `⊕ Add-ons`, `＋ Tenders`). Pull requests for **bug fixes, security hardening, accessibility, and conformance** are always welcome. Please **open an Issue before proposing new UI features or extra chrome** so the calm blank-slate design stays intact.

## Hard Contribution Rules

1. **Zero external dependencies.** Node 18+ built-ins only (`app/`); Python 3.9+ stdlib only (`verify.py`).
2. **Keep private secrets out of `GROVE_DATA_DIR`.** Never write private signing keys, API keys, or withheld `_sd` rationales into shared Grove storage.
3. **Zero real data, zero PII, zero employer/vendor names.** Use 100% synthetic fixtures (`example.invalid`, `TEST-NET` IPs, tree-named placeholders).
4. **LF line endings and UTF-8 bytes.**
5. **DCO sign-off on every commit (`git commit -s`).** Confirms inbound = outbound under `Apache-2.0` (`LICENSE`).
6. **Verify before opening a PR:** Run `python3 verify.py` and confirm exit code `0`.
