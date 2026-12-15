"""Command-line runner for Engine 2 (E2) Threat Detection.

Demo with a JSONL file (one event per line) and the in-memory E3 stand-in:
    python run_e2.py --events sample_data/sample_events.jsonl --run-id RUN1

Against the real E3 SQLite database:
    python run_e2.py --e3-db ../network_monitor.db --run-id <run_id>

Against a custom E3Interface implementation:
    python run_e2.py --e3 my_e3_adapter:RealE3 --run-id 42
"""
from __future__ import annotations

import argparse
import importlib
import json
import sys
from pathlib import Path

_e2_root = Path(__file__).resolve().parent
if str(_e2_root) not in sys.path:
    sys.path.insert(0, str(_e2_root))

from e2_engine import E2Config, E2Engine, InMemoryE3


def main() -> None:
    parser = argparse.ArgumentParser(description="Run E2 threat detection on a run.")
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--events", help="JSONL file loaded into the in-memory E3 stand-in")
    parser.add_argument("--e3", help="module:Class of a real E3Interface implementation")
    parser.add_argument("--e3-db", help="Path to SQLite database file to connect via E3ServiceAdapter")
    parser.add_argument("--out", help="Write the alerts stored in E3 to this JSONL file (demo mode)")
    parser.add_argument("--cooldown", type=float, help="Override cooldown seconds")
    args = parser.parse_args()

    cfg = E2Config()
    if args.cooldown is not None:
        cfg.cooldown_sec = args.cooldown
    if args.e3_db:
        from e2_engine.e3_adapter import E3ServiceAdapter
        e3 = E3ServiceAdapter(args.e3_db)
    elif args.e3:
        mod_name, cls_name = args.e3.split(":")
        e3 = getattr(importlib.import_module(mod_name), cls_name)()
    elif args.events:
        e3 = InMemoryE3()
        with open(args.events, encoding="utf-8") as fh:
            e3.add_events(args.run_id, [json.loads(line) for line in fh if line.strip()])
    else:
        sys.exit("give --events FILE, --e3-db DB_PATH, or --e3 module:Class")

    summary = E2Engine(e3, cfg).run(args.run_id)
    if isinstance(e3, InMemoryE3):
        ranked = sorted(
            e3.alerts.values(),
            key=lambda item: (-item["priority"], item["event_time"], item["rule_id"], item["source_ip"] or ""),
        )
        print(f"{'SEVERITY':9} {'RULE':5} {'ALERT TYPE':42} {'SRC':16} {'DST':16} EVENTS")
        for alert in ranked:
            print(
                f"{alert['severity']:9} {alert['rule_id']:5} {alert['alert_type'][:42]:42} "
                f"{str(alert['source_ip']):16} {str(alert['destination_ip']):16} {len(alert['related_event_ids'])}"
            )
        if args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                for alert in ranked:
                    fh.write(json.dumps(alert) + "\n")
    print("\nDETECTION SUMMARY")
    print(json.dumps(summary.to_dict(), indent=2))


if __name__ == "__main__":
    main()
