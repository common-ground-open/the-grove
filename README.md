# The Grove

> **Consolidated into [`common-ground-open/common-ground`](https://github.com/common-ground-open/common-ground).**
> This repository has been superseded by the single flagship **`common-ground`** repository (the same zero-dependency `stdio` + Streamable HTTP MCP server, built-in local workspace, and synthetic demo packs — now unified in plain English). Use [`common-ground-open/common-ground`](https://github.com/common-ground-open/common-ground) for all future updates.

**The Grove is a zero-dependency, LLM-agnostic shared verification and decision engine — plug it into OpenCode, Open WebUI, or Claude Desktop via MCP, or run its calm built-in local workspace (`node app/server.mjs`).**

*Nurture your garden (just me). Tend your grove (me & others). Steward the forest (public) — on Common Ground.*

- **Swappable AI host (MCP `stdio` + Streamable HTTP):** Plug `app/mcp.mjs` into **OpenCode** (`opencode.json`), **Claude Desktop**, **Cherry Studio**, or **Open WebUI** (`--http`) — or run the built-in zero-dep web UI (`node app/server.mjs`) with the same calm shell as [`the-garden`](https://github.com/common-ground-open/the-garden) plus **`＋ Tenders`**.
- **Leave existing systems of record (`The Hands`) in charge:** Sit read-only between exported CSVs and shared folders; plain code catches row-level mismatches and numeric variances with **zero AI math** and exact `[row N · file.csv]` citations.
- **AI proposes, humans sign:** Over MCP, an AI agent can reconcile data, verify team records, and stage `a / b / c` decision proposals — it can **never** read your local Ed25519 key or sign a packet.
- **Starts as 1 Tender (you) and gets stronger with every collaborator:** Scales on a **shared file server (SMB/NAS)** or an **internal VM** with zero migration (`GROVE_DATA_DIR` uses immutable per-Tender JSON files — never SQLite over SMB). Private signing keys and API keys stay strictly machine-local in `~/.common-ground/grove-local/`.

---

## Option 1: Plug Into OpenCode, Claude Desktop, or Open WebUI via MCP (Zero `npm install`)

Requires **Node 18+**. Clone once and point your MCP host at `app/mcp.mjs`:

### OpenCode (`opencode.json`) — `stdio`
```json
{
  "mcp": {
    "the-grove": {
      "type": "local",
      "command": ["node", "/absolute/path/to/the-grove/app/mcp.mjs"],
      "environment": {
        "GROVE_DATA_DIR": "/path/to/shared-or-local/grove-data"
      }
    }
  }
}
```

### Claude Desktop / Cherry Studio — `stdio`
```json
{
  "mcpServers": {
    "the-grove": {
      "command": "node",
      "args": ["/absolute/path/to/the-grove/app/mcp.mjs"],
      "env": {
        "GROVE_DATA_DIR": "/path/to/shared-or-local/grove-data"
      }
    }
  }
}
```

### Open WebUI — Streamable HTTP (`--http`)
Start the loopback Streamable HTTP server (optionally with a Bearer token):
```sh
GROVE_MCP_TOKEN=replace-with-local-secret node app/mcp.mjs --http
```
Then add `http://127.0.0.1:4175/mcp` in **Open WebUI → Admin → Integrations → MCP (Streamable HTTP)** with your Bearer token.

### What MCP Exposes (7 Tools · 3 Resources · 2 Prompts)
- **Plain-code verification & files:** `grove_status`, `grove_list_sources`, `grove_read_file` (`realpath`-jailed read-only), `grove_reconcile_csv` (row-level diff + integer-cents cost/annualized variance + duplicate-key warnings + Markdown citation table, 0 AI math).
- **Ready-to-run 60-second demos:** [`examples/renewal-seat-leak/`](examples/README.md) (catches ghost/offboarded/duplicate SaaS seats with annualized cost impact) and [`examples/itsm-inventory-drift/`](examples/README.md) (catches ITSM vs. inventory drift without touching either system of record).
- **Multi-Tender trust:** `grove_list_tenders`, `grove_verify_packets` (deterministic `RFC-0001` Draft 0.2 Ed25519 + chain verification across all enrolled Tenders).
- **Human-only signing boundary:** `grove_propose_decision` stages a `pending_human_approval` card with `secret-lint` checks and returns the human sign-off command:
  ```sh
  node app/mcp.mjs --approve <proposal-id> --choose b --rationale "Optional local-only note"
  ```
  *(Withheld rationales stay strictly in `~/.common-ground/grove-local/disclosures.json` and never enter `GROVE_DATA_DIR`.)*

---

## Option 2: Run the Built-In Local Web Workspace (Zero `npm install`)

Requires **Node 18+** and shares the exact same `app/core.mjs` engine and `GROVE_DATA_DIR`:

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

Verifies syntax across `app/core.mjs`, `app/server.mjs`, `app/mcp.mjs`, and `app/ui.html`; zero external UI URLs; loopback token + `Origin` guards; Streamable HTTP Bearer auth; private-key isolation from `GROVE_DATA_DIR`; `realpath` path-traversal blocking; deterministic row-level CSV reconciliation; human-only signing boundary over MCP; multi-Tender Ed25519 signing; and 1-byte tamper detection.

---

## Common Ground Ecosystem & Docs

- **Architecture & Storage Split:** [`ARCHITECTURE.md`](ARCHITECTURE.md) (`app/core.mjs` shared between MCP + web shell, `GROVE_DATA_DIR` vs. `~/.common-ground/grove-local/`, Solo → SMB → Internal VM growth path)
- **Security Policy & Threat Model:** [`SECURITY.md`](SECURITY.md)
- **Personal Workspace (just me):** [`the-garden`](https://github.com/common-ground-open/the-garden) (Live Local App + [Offline Air-Gap Edition](https://common-ground-open.github.io/the-garden/))
- **Open Wire Standard (public):** [`the-forest`](https://github.com/common-ground-open/the-forest) (`RFC-0001: grove-packet.v1`, `RFC-0002: grove-intake.v1`, conformance suites, and reference Python/Node verifiers)

## Licensing

Licensed under [`Apache-2.0`](LICENSE). All sample fixtures are 100% synthetic (`example.invalid`, `TEST-NET` IPs, tree-named placeholders).
