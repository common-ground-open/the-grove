#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Cross-platform, zero-dependency verifier for A Grove."""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent


class StrictHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.dup_attrs: list[tuple[str, str]] = []
        self.scripts: list[tuple[dict[str, str | None], str]] = []
        self._in_script = False
        self._attrs: dict[str, str | None] = {}
        self._buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        seen: dict[str, str | None] = {}
        for k, v in attrs:
            kl = k.lower()
            if kl in seen:
                self.dup_attrs.append((t, kl))
            else:
                seen[kl] = v
        if t == "script":
            self._in_script = True
            self._attrs = seen
            self._buf = []

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self._in_script:
            self.scripts.append((self._attrs, "".join(self._buf)))
            self._in_script = False


def main() -> int:
    node = shutil.which("node")
    if not node:
        raise SystemExit("ERROR: `node` (18+) not found on PATH.")

    app_dir = ROOT / "app"
    for name in ("core.mjs", "server.mjs", "mcp.mjs", "smoke_test.mjs", "mcp_smoke_test.mjs"):
        fp = app_dir / name
        if not fp.is_file():
            raise SystemExit(f"FAILED: missing app/{name}")
        if subprocess.run([node, "--check", str(fp)]).returncode != 0:
            raise SystemExit(f"FAILED: app/{name} failed node --check")

    ui = app_dir / "ui.html"
    if not ui.is_file():
        raise SystemExit("FAILED: missing app/ui.html")
    ui_text = ui.read_text(encoding="utf-8")
    urls = re.findall(r"https?://[^\s\"'<>`)]+", ui_text, flags=re.IGNORECASE)
    bad_urls = [u for u in urls if not u.startswith(("http://127.0.0.1", "http://localhost"))]
    if bad_urls:
        raise SystemExit(f"FAILED: app/ui.html contains external URLs: {bad_urls[:5]}")

    parser = StrictHTMLParser()
    parser.feed(ui_text)
    parser.close()
    if parser.dup_attrs:
        raise SystemExit(f"FAILED: app/ui.html duplicate attrs: {parser.dup_attrs[:5]}")

    with tempfile.TemporaryDirectory() as tmp:
        for idx, (attrs, body) in enumerate(parser.scripts, start=1):
            if "src" in attrs:
                raise SystemExit(f"FAILED: app/ui.html script #{idx} must not load external src")
            js_file = Path(tmp) / f"ui_{idx}.js"
            js_file.write_text(body, encoding="utf-8")
            if subprocess.run([node, "--check", str(js_file)]).returncode != 0:
                raise SystemExit(f"FAILED: app/ui.html inline script #{idx} failed node --check")

    if subprocess.run([node, str(app_dir / "smoke_test.mjs")]).returncode != 0:
        raise SystemExit("FAILED: app/smoke_test.mjs failed")

    if subprocess.run([node, str(app_dir / "mcp_smoke_test.mjs")]).returncode != 0:
        raise SystemExit("FAILED: app/mcp_smoke_test.mjs failed")

    print("OK: app/core.mjs + app/server.mjs + app/mcp.mjs + app/ui.html verified (0 external deps, 0 external UI URLs)")
    print("ALL THE GROVE CHECKS OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
