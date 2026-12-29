import argparse
import json
import sys
from datetime import date
from pathlib import Path

BACKUPS = Path("/var/backups/crm")


def read_backup(kind, day):
    path = BACKUPS / f"{kind}-{day.isoformat()}.json"
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def summarize(backup):
    return {name: len(rows) for name, rows in backup.items()}


def main():
    parser = argparse.ArgumentParser(description="Show what a nightly backup contains")
    parser.add_argument("day", type=date.fromisoformat, help="YYYY-MM-DD")
    parser.add_argument("--kind", choices=["full", "incremental"], default="full")
    args = parser.parse_args()

    try:
        backup = read_backup(args.kind, args.day)
    except FileNotFoundError:
        print("no backup for that day", file=sys.stderr)
        return 1

    for table, count in summarize(backup).items():
        print(f"{table}: {count}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
