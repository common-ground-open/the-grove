# Synthetic 60-Second Grove Demos

All records in `examples/` are 100% synthetic (`example.invalid`, tree-named accounts, fictional asset/ticket IDs). They let anyone test-drive `the-grove` inside **OpenCode**, **Claude Desktop**, **Open WebUI**, or `node app/server.mjs` in under a minute without preparing data first.

## Demo 1: `renewal-seat-leak/` (Hard Dollar Savings)
- **Files:** `identity-active.csv` (active directory export) vs. `vendor-billing.csv` (upcoming SaaS renewal invoice at `$45.00/mo` per seat).
- **What plain code catches (0 AI math):**
  - `4` valid active seats
  - `2` offboarded accounts still billed Active (`maple`, `willow` — `$90.00/mo`)
  - `3` ghost seats absent from active directory (`juniper`, `rowan`, `spruce` — `$135.00/mo`)
  - `1` duplicate billing line (`alder`, rows 2 & 11 — `$45.00/mo`)
  - **Total flagged variance:** `6` items = **`$270.00/mo` (`$3,240.00/yr` annualized)**, with exact `[row N · vendor-billing.csv]` citations.

## Demo 2: `itsm-inventory-drift/` (Reconciling Existing Tools Without Replacing Them)
- **Files:** `itsm-offboarding.csv` (closed offboarding tickets) vs. `inventory-assigned.csv` (still-assigned hardware).
- **What plain code catches (0 AI math):**
  - `2` offboarded users whose laptops remain marked `Active` in inventory (`AST-1003`, `AST-1004`)
  - `1` assignee mismatch (`AST-1002`: `birch` vs. `cedar`)
  - `1` ticket missing from inventory (`AST-1005`) and `1` inventory asset with no matching ticket (`AST-1006`)
- Existing ITSM and inventory systems stay 100% in charge of writes — The Grove acts strictly as a read-only reconciliation lens and human-signed decision log.

## Try Either Demo in 10 Seconds (Zero Setup)
After pointing OpenCode or Claude Desktop at `app/mcp.mjs` (see root [`README.md`](../README.md)):
1. Grant `examples/renewal-seat-leak/` (or paste both CSVs inline) and ask your AI host:
   > *"Run `grove_reconcile_csv` on `identity-active.csv` and `vendor-billing.csv`, show the exact flagged cost and row citations, and stage an `a / b / c` decision with `grove_propose_decision`."*
2. Notice the AI **cannot sign** — run the printed human approval command:
   ```sh
   node app/mcp.mjs --approve <proposal-id> --choose b --rationale "Hold renewal until 6 excess seats are removed"
   ```
3. Run `grove_verify_packets` to prove the signed `RFC-0001` decision verifies offline in plain code.
