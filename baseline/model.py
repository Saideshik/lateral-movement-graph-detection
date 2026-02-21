from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Dict, Tuple

import pandas as pd


@dataclass
class BaselineModel:
    # counts
    user_auth_counts: Dict[str, int]
    user_device_auth_counts: Dict[str, int]  # key: "user|device"
    dev_out_counts: Dict[str, int]
    dev_dev_counts: Dict[str, int]  # key: "src|dst|proto"

    lookback_days: int

    def p_user_device_auth(self, user: str, device: str) -> float:
        denom = self.user_auth_counts.get(user, 0)
        if denom <= 0:
            return 0.0
        return self.user_device_auth_counts.get(f"{user}|{device}", 0) / denom

    def p_dev_dev(self, src: str, dst: str, proto: str) -> float:
        denom = self.dev_out_counts.get(src, 0)
        if denom <= 0:
            return 0.0
        return self.dev_dev_counts.get(f"{src}|{dst}|{proto}", 0) / denom

    def to_json(self) -> str:
        return json.dumps(
            {
                "user_auth_counts": self.user_auth_counts,
                "user_device_auth_counts": self.user_device_auth_counts,
                "dev_out_counts": self.dev_out_counts,
                "dev_dev_counts": self.dev_dev_counts,
                "lookback_days": self.lookback_days,
            },
            indent=2,
            sort_keys=True,
        )

    @staticmethod
    def from_json(s: str) -> "BaselineModel":
        d = json.loads(s)
        return BaselineModel(
            user_auth_counts=d.get("user_auth_counts", {}),
            user_device_auth_counts=d.get("user_device_auth_counts", {}),
            dev_out_counts=d.get("dev_out_counts", {}),
            dev_dev_counts=d.get("dev_dev_counts", {}),
            lookback_days=int(d.get("lookback_days", 14)),
        )


def train_baseline(events: pd.DataFrame, lookback_days: int = 14) -> BaselineModel:
    df = events.copy()

    # AUTH edges
    auth = df[df["protocol"].str.upper() == "AUTH"].copy()
    auth["user"] = auth["src_user"].astype(str)
    auth["device"] = auth["dst_device"].astype(str)

    user_auth_counts = auth.groupby("user").size().to_dict()
    user_device_auth_counts = auth.groupby(["user", "device"]).size().to_dict()
    user_device_auth_counts = {f"{u}|{d}": int(c) for (u, d), c in user_device_auth_counts.items()}

    # remote edges
    rem = df[df["protocol"].str.upper().isin(["RDP", "SSH", "SMB"])].copy()
    rem["src"] = rem["src_device"].astype(str)
    rem["dst"] = rem["dst_device"].astype(str)
    rem["proto"] = rem["protocol"].str.upper()

    dev_out_counts = rem.groupby("src").size().to_dict()
    dev_dev_counts = rem.groupby(["src", "dst", "proto"]).size().to_dict()
    dev_dev_counts = {f"{s}|{d}|{p}": int(c) for (s, d, p), c in dev_dev_counts.items()}

    return BaselineModel(
        user_auth_counts={k: int(v) for k, v in user_auth_counts.items()},
        user_device_auth_counts=user_device_auth_counts,
        dev_out_counts={k: int(v) for k, v in dev_out_counts.items()},
        dev_dev_counts=dev_dev_counts,
        lookback_days=lookback_days,
    )
