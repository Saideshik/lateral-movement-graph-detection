from __future__ import annotations

import argparse
import os

from ingest.csv_ingest import load_events_csv
from baseline.model import train_baseline


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", required=True, help="Path to events CSV")
    ap.add_argument("--out", required=True, help="Path to write baseline JSON")
    ap.add_argument("--lookback-days", type=int, default=14)
    args = ap.parse_args()

    df = load_events_csv(args.events)
    model = train_baseline(df, lookback_days=args.lookback_days)

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(model.to_json())

    print(f"Baseline written to {args.out}")


if __name__ == "__main__":
    main()
