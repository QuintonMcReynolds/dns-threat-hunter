"""Public threat lists. They are downloaded whole, so no site you visit is ever sent anywhere."""

import urllib.request
from pathlib import Path

CACHE = Path.home() / ".cache" / "dns-threat-hunter"
_RAW = "https://raw.githubusercontent.com"
_PHISH = f"{_RAW}/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE"
SOURCES = {
    "hagezi-threat-feeds": [
        f"{_RAW}/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt",
    ],
    "phishing-database": [
        f"{_PHISH}/phishing-domains-ACTIVE1.txt",
        f"{_PHISH}/phishing-domains-ACTIVE2.txt",
    ],
    "popular": [f"{_RAW}/zer0h/top-1000000-domains/master/top-100000-domains"],
}


def update(cache: Path = CACHE) -> None:
    cache.mkdir(parents=True, exist_ok=True)
    for name, urls in SOURCES.items():
        parts = []
        for url in urls:
            with urllib.request.urlopen(url, timeout=120) as r:
                parts.append(r.read().decode("utf-8", "replace"))
        text = "\n".join(parts)
        count = len(parse(text))
        if count < 1000:
            raise SystemExit(f"{name}: only {count} domains downloaded; keeping the old list")
        partial = cache / f"{name}.partial"
        partial.write_text(text, encoding="utf-8")
        partial.replace(cache / f"{name}.txt")
        print(f"{name}: {count:,} domains")


def parse(text: str) -> set[str]:
    lines = (line.strip().lower() for line in text.splitlines())
    return {line for line in lines if line and line[0] not in "#!" and "." in line}


def load(cache: Path = CACHE) -> dict[str, set[str]]:
    lists = {}
    for name in SOURCES:
        file = cache / f"{name}.txt"
        if not file.exists():
            raise SystemExit("Threat lists are missing. Run: dnshunter update")
        lists[name] = parse(file.read_text(encoding="utf-8"))
    return lists
