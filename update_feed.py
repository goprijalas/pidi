#!/usr/bin/env python3
"""
update_feed.py  -  Pidi Phase 2, Step A
Downloads a free phishing-domain feed, cleans it, remembers it for 14 days,
and saves everything into blocklist.json.

Run it:   python update_feed.py        (Windows: py update_feed.py)
No pip install needed - only Python's built-in libraries.
"""
import json
import re
import sys
from datetime import date, datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

# ── Settings you can change ─────────────────────────────────────────────────
FEEDS = {
    # name: url.  phishunt = free, CC0 (public domain), no key, one phishing domain per line, updated hourly.
    "phishunt": "https://phishunt.io/feed.txt",
}
OUT_FILE = Path("blocklist.json")
KEEP_DAYS = 14                      # the feed only shows the last 24h, so WE remember older ones
MAX_BYTES = 20_000_000              # never read more than 20 MB (protects your laptop)
USER_AGENT = "PidiScamDetector/0.2 (student learning project)"

# A valid domain: labels like "abc-1.", then a TLD (letters, or punycode like xn--p1ai)
DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$"
)


def download(url: str) -> str:
    req = Request(url, headers={"User-Agent": USER_AGENT})
    with urlopen(req, timeout=30) as resp:
        return resp.read(MAX_BYTES).decode("utf-8", errors="replace")


def parse_feed(text: str) -> set:
    """Turn raw feed text into a clean set of domains. NEVER trust downloaded data: validate it."""
    domains = set()
    for line in text.splitlines():
        line = line.strip().lower()
        if not line or line.startswith("#"):
            continue
        line = re.sub(r"^[a-z]+://", "", line)      # remove http:// if a feed gives full URLs
        line = re.split(r"[/?#:]", line, maxsplit=1)[0]   # keep only the host part
        if DOMAIN_RE.match(line):
            domains.add(line)
    return domains


def merge(old: dict, fresh: set, today: date, keep_days: int = KEEP_DAYS) -> dict:
    """old = {domain: 'YYYY-MM-DD last seen'}.  Fresh domains get today's date.
    Old domains that disappeared from the feed are kept until they're older than keep_days."""
    merged = {d: today.isoformat() for d in fresh}
    for domain, seen in old.items():
        if domain in merged:
            continue
        try:
            age = (today - date.fromisoformat(seen)).days
        except ValueError:
            continue                                  # corrupted date -> drop that entry
        if age <= keep_days:
            merged[domain] = seen
    return merged


def load_old() -> dict:
    if not OUT_FILE.exists():
        return {}
    try:
        data = json.loads(OUT_FILE.read_text(encoding="utf-8"))
        old = data.get("domains", {})
        return old if isinstance(old, dict) else {}
    except (json.JSONDecodeError, OSError):
        return {}                                     # broken file? start fresh instead of crashing


def defang(domain: str) -> str:
    """security habit: write 'evil.com' as 'evil[.]com' so nobody clicks it by accident."""
    return domain.replace(".", "[.]")


def main() -> int:
    fresh = set()
    for name, url in FEEDS.items():
        try:
            got = parse_feed(download(url))
            print(f"[ok]   {name}: {len(got):,} valid domains")
            fresh |= got
        except Exception as e:                        # network down, blocked, timeout...
            print(f"[fail] {name}: {e}")

    if not fresh:
        print("No fresh data - keeping your old blocklist.json untouched.")
        return 1

    old = load_old()
    merged = merge(old, fresh, date.today())
    new_today = len([d for d in fresh if d not in old])

    data = {
        "updated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sources": list(FEEDS),
        "count": len(merged),
        "domains": dict(sorted(merged.items())),
    }
    tmp = OUT_FILE.with_suffix(".tmp")                # write to a temp file first, then swap:
    tmp.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
    tmp.replace(OUT_FILE)                             # so a crash never leaves a half-written file

    print(f"\nNew domains this run : {new_today:,}")
    print(f"Total in blocklist   : {len(merged):,}")
    print(f"File size            : {OUT_FILE.stat().st_size / 1024:,.0f} KB")
    print("Sample (defanged - DO NOT open these):")
    for d in list(merged)[:3]:
        print("   ", defang(d))
    return 0


if __name__ == "__main__":
    sys.exit(main())
