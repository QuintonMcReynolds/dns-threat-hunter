import argparse
import os
from pathlib import Path

from . import intel
from .adguard import read_log
from .hunt import hunt
from .report import print_summary, write_html

DEFAULT_REPORT = Path.home() / ".local/share/dns-threat-hunter/report.html"


def main() -> None:
    parser = argparse.ArgumentParser(prog="dnshunter", description="Hunts threats in DNS logs.")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("update", help="download the latest threat lists")
    p = sub.add_parser("hunt", help="analyse a query log")
    p.add_argument("log", type=Path, help="AdGuard Home's querylog.json")
    p.add_argument("--report", type=Path, default=DEFAULT_REPORT, help="where to write the report")
    p.add_argument("--ignore", type=Path, help="file of domains you have checked, one per line")
    p.add_argument("--fail-on-high", action="store_true", help="exit with 2 on a high finding")
    args = parser.parse_args()

    if args.command == "update":
        intel.update()
        return
    if not args.log.exists():
        raise SystemExit(f"No such file: {args.log}")
    ignore = frozenset()
    if args.ignore:
        ignore = frozenset(intel.parse(args.ignore.read_text(encoding="utf-8")))
    result = hunt(list(read_log(args.log)), intel.load(), ignore)
    print_summary(result)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    write_html(result, args.report)
    os.chmod(args.report, 0o600)  # it lists sites your household visits
    print(f"\nReport: {args.report}")
    if args.fail_on_high and any(s.level == "high" for s in result.suspects):
        raise SystemExit(2)
