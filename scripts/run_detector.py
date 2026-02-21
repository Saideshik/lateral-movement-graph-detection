from __future__ import annotations

import argparse
import json
import os
from datetime import timedelta

import pandas as pd

from ingest.csv_ingest import load_events_csv
from baseline.model import BaselineModel
from graph.builder import build_graph, window_subgraph
from detect.path_detector import detect_in_window


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", required=True, help="Path to events CSV")
    ap.add_argument("--baseline", required=True, help="Path to baseline JSON")
    ap.add_argument("--out", required=True, help="Alerts output JSONL path")
    ap.add_argument("--window-min", type=int, default=60)
    ap.add_argument("--hop-limit", type=int, default=4)
    ap.add_argument("--rare-threshold", type=float, default=0.01)
    ap.add_argument("--min-score", type=int, default=40)
    args = ap.parse_args()

    df = load_events_csv(args.events)

    with open(args.baseline, "r", encoding="utf-8") as f:
        baseline = BaselineModel.from_json(f.read())

    G = build_graph(df)

    window = timedelta(minutes=args.window_min)
    start = df["ts"].min()
    end = df["ts"].max() + timedelta(seconds=1)

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    out_count = 0

    with open(args.out, "w", encoding="utf-8") as f:
        t = start
        while t < end:
            H = window_subgraph(G, t, t + window)
            alerts = detect_in_window(
                H,
                baseline=baseline,
                start_ts=t,
                end_ts=t + window,
                hop_limit=args.hop_limit,
                rare_threshold=args.rare_threshold,
                min_score=args.min_score,
            )
            for a in alerts:
                f.write(json.dumps(a.to_dict()) + "\n")
                out_count += 1
            t += window

    print(f"Wrote {out_count} alerts to {args.out}")


if __name__ == "__main__":
    main()
