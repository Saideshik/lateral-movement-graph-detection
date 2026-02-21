from __future__ import annotations

import pandas as pd


REQUIRED_COLS = [
    "ts",
    "src_user",
    "src_device",
    "dst_device",
    "protocol",
]


def load_events_csv(path: str) -> pd.DataFrame:
    df = pd.read_csv(path)
    missing = [c for c in REQUIRED_COLS if c not in df.columns]
    if missing:
        raise ValueError(f"Missing required columns: {missing}")

    # Normalize empties
    for c in ["src_user", "src_device", "dst_device", "protocol", "auth_type", "dst_segment"]:
        if c in df.columns:
            df[c] = df[c].fillna("").astype(str)

    # Parse ts
    df["ts"] = pd.to_datetime(df["ts"], utc=True, errors="coerce")
    if df["ts"].isna().any():
        bad = df[df["ts"].isna()].head(5)
        raise ValueError(f"Found invalid timestamps. Example rows:\n{bad}")

    # Defaults
    if "is_admin" not in df.columns:
        df["is_admin"] = 0
    df["is_admin"] = df["is_admin"].fillna(0).astype(int).clip(0, 1)

    if "dst_sensitivity" not in df.columns:
        df["dst_sensitivity"] = 0
    df["dst_sensitivity"] = df["dst_sensitivity"].fillna(0).astype(int).clip(0, 3)

    if "auth_type" not in df.columns:
        df["auth_type"] = ""

    if "dst_segment" not in df.columns:
        df["dst_segment"] = ""

    df = df.sort_values("ts").reset_index(drop=True)
    return df
