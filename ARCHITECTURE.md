# The Grove — Architecture, Storage & Permission Spec

> **Design goal:** Start solo on day 1 (1 Tender, pointing at a local folder or file share) with the exact same calm interface as The Garden — and scale seamlessly to a team on an internal VM by clicking **`＋ Tenders`**, with zero rewrite and zero SQLite-over-SMB lock corruption.

## 1. Storage Split (`GROVE_DATA_DIR` vs. Machine-Local Secrets)

### Shared Directory (`GROVE_DATA_DIR` — local folder, SMB/NAS file share, or VM disk)
```text
<GROVE_DATA_DIR>/
├── grove.json                        # Grove ID, name, ring (1), epoch ("e0"), createdAt
├── tenders/
│   └── <tender-id>/
│       ├── profile.json              # Display name, role, enrolled Ed25519 PUBLIC key, allowedSources
│       └── packets/
│           └── seq-000000.json       # Immutable RFC-0001 Draft 0.2 signed packet (atomic temp+rename)
├── seeds/
│   └── <seed-id>.json                # Shared seed thread (per-file atomic JSON)
├── proposals/
│   └── <prop-id>.json                # Staged a/b/c MCP decision proposals (pending human sign-off)
└── sources/
    └── connectors.json               # Registered read-only shared folder sources
```

### Machine-Local Private Directory (`~/.common-ground/grove-local/` — NEVER Shared)
```text
~/.common-ground/grove-local/
├── device-key.json                   # This machine's PRIVATE Ed25519 signing key (0600)
├── compute.json                      # Ollama/LM Studio URLs + optional API keys (0600, masked to UI)
└── disclosures.json                  # Withheld _sd rationales for packets signed by this machine (0600)
```

Because `device-key.json`, `compute.json`, and `disclosures.json` never enter `GROVE_DATA_DIR`, placing `GROVE_DATA_DIR` on a shared file server never exposes any Tender's private signing key, API keys, or withheld rationales.

## 2. Solo → File Share → Internal VM Growth Path

1. **Solo (Day 1):** Run `node app/server.mjs` locally (`127.0.0.1:4174`). Auto-enrolls this device as the founding Tender (`role: "founder"`).
2. **Small Group (File Server / SMB):** Each Tender runs `GROVE_DATA_DIR=/path/to/share node app/server.mjs` on their own machine. Per-Tender `packets/` folders and per-seed JSON files prevent SMB write collisions; OS/AD ACLs protect raw source folders.
3. **Team / Enterprise (Internal VM):** Run `node app/server.mjs` or `node app/mcp.mjs --http` behind an internal HTTPS + SSO reverse proxy pointing at the exact same `GROVE_DATA_DIR`, enforcing per-Tender read-only source access server-side with zero data migration.

## 3. Swappable Host Architecture (`app/core.mjs`)

- **`app/core.mjs`** holds the zero-dependency storage split, `realpath` folder jail, deterministic row-level CSV reconciliation, secret-lint guard, and `RFC-0001` Ed25519 signing/verification.
- **`app/mcp.mjs`** exposes `core.mjs` over standard MCP (`stdio` for OpenCode / Claude Desktop / Cherry Studio; `--http` Streamable HTTP for Open WebUI) while keeping private signing strictly human-initiated (`--approve`).
- **`app/server.mjs` + `app/ui.html`** exposes the exact same `core.mjs` as a zero-Docker local web shell.
