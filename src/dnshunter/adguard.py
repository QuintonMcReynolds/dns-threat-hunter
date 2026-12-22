"""Reads AdGuard Home's query log. The log is only ever opened for reading."""

import base64
import json
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

# AdGuard "Reason" codes that mean the lookup was blocked.
BLOCKED = {3, 4, 5, 6, 8}  # block list, safe browsing, parental, invalid, blocked service


@dataclass(frozen=True, slots=True)
class Lookup:
    time: float  # Unix seconds
    name: str
    qtype: str
    client: str
    blocked: bool
    nxdomain: bool


def parse_time(text: str) -> float:
    """AdGuard writes nanoseconds, which datetime can't parse. Seconds are enough here."""
    base = datetime.strptime(text[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    offset = text[19:].lstrip(".0123456789")
    if offset in ("Z", ""):
        return base.timestamp()
    sign = 1 if offset[0] == "+" else -1
    return base.timestamp() - sign * (int(offset[1:3]) * 3600 + int(offset[4:6]) * 60)


def is_nxdomain(answer: str | None) -> bool:
    try:
        return base64.b64decode(answer or "")[3] & 0x0F == 3  # response code in the DNS header
    except (ValueError, IndexError):
        return False


def parse_line(line: str) -> Lookup | None:
    try:
        row = json.loads(line)
        result = row.get("Result") or {}
        return Lookup(
            time=parse_time(row["T"]),
            name=row["QH"].rstrip(".").lower(),
            qtype=row.get("QT", ""),
            client=row.get("IP", ""),
            blocked=result.get("Reason") in BLOCKED,
            nxdomain=is_nxdomain(row.get("Answer")),
        )
    except (ValueError, KeyError, TypeError, AttributeError):
        return None  # a line cut short while AdGuard is still writing


def read_log(path: Path) -> Iterator[Lookup]:
    """Reads querylog.json, preceded by the rotated querylog.json.1 when there is one."""
    for file in (path.with_name(path.name + ".1"), path):
        if file.exists():
            with file.open(encoding="utf-8", errors="replace") as f:
                yield from filter(None, map(parse_line, f))
