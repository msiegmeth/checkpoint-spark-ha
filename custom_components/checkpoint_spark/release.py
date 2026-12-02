"""Latest firmware per release line from Check Point's public release articles (SK).

The gateway itself has no "update available" flag and the cloud auto-upgrade is staged, so the
integration compares the installed image with the "Latest / General Availability (GA) Firmware"
row of the release article for its firmware line. Read-only, no login, one request per check.
"""

from __future__ import annotations

import html
import json
import re
from typing import Any

SK_URL = "https://support.checkpoint.com/results/sk/{sk}"

# firmware line (from the installed image) -> release article listing that line
SK_BY_LINE = {
    "R81.10": "sk179615",
    "R82.00": "sk183406",
}

_IMAGE_RE = re.compile(r"^R(\d+)_(\d+)_(\d+)_(\d+)$")
_NEXT_DATA_RE = re.compile(r'<script id="__NEXT_DATA__"[^>]*>(.*?)</script>', re.S)
_ROW_RE = re.compile(
    r"(General Availability \(GA\) Firmware|Recommended Firmware)\s*\*?\s+"
    r"(R\d+(?:\.\d+)+)\s+Build\s+(\d+)"
)


def parse_image(image: str | None) -> dict[str, str] | None:
    """"R81_996005005_10_17" -> {version: R81.10.17, build: 996005005, line: R81.10}."""
    m = _IMAGE_RE.match((image or "").strip())
    if not m:
        return None
    major, build, minor, patch = m.groups()
    line = f"R{major}.{minor}"
    return {"version": f"{line}.{patch}", "build": build, "line": line}


def sk_for_line(line: str) -> str | None:
    return SK_BY_LINE.get(line)


def _article_text(page: str) -> tuple[str, str | None]:
    """Plain text of the article body plus its last-modified date (page embeds it as JSON)."""
    body, modified = page, None
    m = _NEXT_DATA_RE.search(page)
    if m:
        try:
            data = json.loads(m.group(1))["props"]["pageProps"]["data"]
            body, modified = data.get("solution") or "", data.get("lastModified")
        except (ValueError, KeyError, TypeError):
            pass
    text = html.unescape(re.sub(r"<[^>]+>", " ", body)).replace("\xa0", " ")
    return re.sub(r"\s+", " ", text), modified


def parse_release_page(page: str) -> dict[str, Any]:
    """-> {ga: {version, build}, recommended: {...}, last_modified}; empty dict if not found."""
    text, modified = _article_text(page)
    out: dict[str, Any] = {}
    for m in _ROW_RE.finditer(text):
        key = "ga" if m.group(1).startswith("General") else "recommended"
        out.setdefault(key, {"version": m.group(2), "build": m.group(3)})
    if "ga" not in out:
        return {}
    out["last_modified"] = modified
    return out
