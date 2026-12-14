# Security Policy & Threat Model

**The Grove** (`app/server.mjs` + `app/ui.html`) is a zero-dependency shared workspace designed to keep private signing keys, API keys, and withheld rationales strictly machine-local while sharing immutable, Ed25519-verifiable team records.

## Enforced Controls

1. **Loopback-by-default & localhost CSRF/DNS-rebinding defense.** Binds strictly to `127.0.0.1` by default, enforces a per-launch 256-bit random `X-Grove-Token` (`crypto.timingSafeEqual`), validates `Host` and `Origin`, and serves strict CSP (`connect-src 'self'`, `img-src 'self' data: blob:`) with `X-Frame-Options: DENY`.
2. **Strict secret split from shared storage.** Private Ed25519 keys (`device-key.json`), API keys (`compute.json`), and withheld `_sd` rationales (`disclosures.json`) live strictly in `~/.common-ground/grove-local/` (`0600` on POSIX) and are never written into `GROVE_DATA_DIR`. API keys are masked in all browser responses and signing keys are never exposed to any LLM.
3. **Read-only `realpath` folder jail & per-Tender source allow-lists.** Granted shared folders are strictly read-only, capped at 5 MB per file read, verified with `fs.realpathSync()` against `..` and symlink traversal, and filtered by each Tender's `allowedSources`.
4. **Plain-code verification & untrusted-context prompt fence.** Cross-Tender Ed25519 signature verification (`GET /api/packets/verify`) and CSV reconciliation (`POST /api/reconcile`) run deterministically in plain code with zero AI calls. File/CSV excerpts passed to any LLM are wrapped in an explicit untrusted-data fence.

## Known Limits

* **VM deployment requires TLS + reverse-proxy auth:** When deploying on an internal VM for multiple browsers over a network, terminate HTTPS and corporate SSO authentication at a reverse proxy in front of `app/server.mjs` (do not expose raw HTTP on a public interface).
* **OS-level compromise:** Malware running as the local OS user can read `~/.common-ground/grove-local/`.

## Reporting a Vulnerability

Never include real personal data, employer details, keys, or screenshots in bug reports. Use 100% synthetic fixtures (`example.invalid`, `TEST-NET` IPs).
