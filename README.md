# The Grove

**The Grove is an open-source, LLM-agnostic shared workspace — start solo on day 1 and invite collaborators (`Tenders`) anytime, whether two friends tending a project together or a team inside an organization.**

*Nurture your garden (just me). Tend your grove (me & others). Steward the forest (public) — on Common Ground.*

- **Same calm interface as [`the-garden`](https://github.com/common-ground-open/the-garden)**, with one extra sidebar button: **`＋ Tenders`**.
- **Starts as 1 Tender (you)** and scales to a team on a **shared file server (SMB/NAS)** or an **internal VM** with zero migration (`GROVE_DATA_DIR` uses immutable per-Tender JSON files — never SQLite over SMB).
- **Private keys stay strictly machine-local:** Your Ed25519 signing key and API keys live in `~/.common-ground/grove-local/`, never in the shared `GROVE_DATA_DIR`.
- **Organizations control data access; you control your screen:** Read-only shared folders & CSVs stay governed by folder/Tender allow-lists, plain code checks numeric discrepancies with zero AI math, and you flip between **Cards / Table / Summary** next to your chat.

---

## Run Locally in 10 Seconds (Zero `npm install`)

Requires **Node 18+**:

```sh
node app/server.mjs
# Open http://127.0.0.1:4174 in your browser
```

Point shared team storage at a local folder, network file share, or VM disk:

```sh
GROVE_DATA_DIR=/path/to/shared/grove node app/server.mjs
```

### Opt-In Add-ons (`⊕ Add-ons`)
Fresh Groves start clean with `0` enabled Add-ons:
1. **Shared Files & CSV** — Grant read-only folders (`.csv`, `.md`, `.txt`, `.json`, `.docx`, images), switch **Cards / Table / Summary**, and run plain-code CSV reconciliation (zero AI math).
2. **Team Decisions & Receipts (`RFC-0001`)** — Weigh `a / b / c` choices with withheld rationale (`_sd`), sign with your machine-local Ed25519 key, and verify every enrolled Tender's packets in plain code.
3. **Screenshot Redactor** — Paint burn-in black boxes over sensitive fields before pasting into any cloud LLM.

---

## Run the Integrity & Security Suite

Requires Python 3.9+ and Node 18+ (zero external packages):

```sh
python3 verify.py          # Linux / macOS
python verify.py           # Windows
```

Verifies syntax, zero external UI URLs, loopback token + `Origin` guards, private-key isolation from `GROVE_DATA_DIR`, `realpath` path-traversal blocking, deterministic CSV reconciliation, multi-Tender Ed25519 signing, and 1-byte tamper detection.

---

## Common Ground Ecosystem & Docs

- **Architecture & Storage Split:** [`ARCHITECTURE.md`](ARCHITECTURE.md) (`GROVE_DATA_DIR` vs. `~/.common-ground/grove-local/`, Solo → SMB → Internal VM growth path)
- **Security Policy & Threat Model:** [`SECURITY.md`](SECURITY.md)
- **Personal Workspace (just me):** [`the-garden`](https://github.com/common-ground-open/the-garden) (Live Local App + [Offline Air-Gap Edition](https://common-ground-open.github.io/the-garden/))
- **Open Wire Standard (public):** [`the-forest`](https://github.com/common-ground-open/the-forest) (`RFC-0001: grove-packet.v1`, `RFC-0002: grove-intake.v1`, conformance suites, and reference Python/Node verifiers)

## Licensing

Licensed under [`Apache-2.0`](LICENSE). All sample fixtures are 100% synthetic (`example.invalid`, `TEST-NET` IPs, tree-named placeholders).
