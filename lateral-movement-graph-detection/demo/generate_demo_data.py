from __future__ import annotations

import argparse
import random
from datetime import datetime, timedelta, timezone

import pandas as pd


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def generate(days: int, seed: int) -> pd.DataFrame:
    random.seed(seed)

    now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    start = now - timedelta(days=days)

    users = ["alice", "bob", "charlie", "dana", "svc_backup"]
    workstations = ["WS-01", "WS-02", "WS-03", "WS-04"]
    servers = ["APP-01", "APP-02", "DB-01"]
    dc = ["DC-01"]

    # segment + sensitivity tags
    segment = {**{w: "corp" for w in workstations}, **{s: "prod" for s in servers}, **{d: "dc" for d in dc}}
    sensitivity = {**{w: 0 for w in workstations}, "APP-01": 1, "APP-02": 1, "DB-01": 3, "DC-01": 3}

    rows = []

    def add(ts, src_user="", src_device="", dst_device="", protocol="AUTH", auth_type="Kerberos", is_admin=0):
        rows.append(
            {
                "ts": _iso(ts),
                "src_user": src_user,
                "src_device": src_device,
                "dst_device": dst_device,
                "protocol": protocol,
                "auth_type": auth_type,
                "is_admin": int(is_admin),
                "dst_sensitivity": int(sensitivity.get(dst_device, 0)),
                "dst_segment": segment.get(dst_device, ""),
            }
        )

    # Normal behavior: users log into their usual workstation daily, occasionally RDP to APP-01
    user_home = {
        "alice": "WS-01",
        "bob": "WS-02",
        "charlie": "WS-03",
        "dana": "WS-04",
        "svc_backup": "APP-02",
    }

    for day in range(days):
        base = start + timedelta(days=day)
        for u in ["alice", "bob", "charlie", "dana"]:
            # morning login
            add(base + timedelta(hours=14, minutes=random.randint(0, 45)), src_user=u, dst_device=user_home[u], protocol="AUTH", auth_type="Kerberos", is_admin=0)
            # occasional RDP from workstation to app server (admin users: dana)
            if random.random() < 0.15:
                src = user_home[u]
                add(base + timedelta(hours=16, minutes=random.randint(0, 45)), src_device=src, dst_device="APP-01", protocol="RDP", auth_type="", is_admin=int(u == "dana"))
        # service account stable SSH
        add(base + timedelta(hours=2, minutes=random.randint(0, 59)), src_user="svc_backup", dst_device="APP-02", protocol="AUTH", auth_type="Kerberos", is_admin=1)
        if random.random() < 0.2:
            add(base + timedelta(hours=2, minutes=random.randint(0, 59)), src_device="APP-02", dst_device="DB-01", protocol="SSH", auth_type="", is_admin=1)

    # --- Attack Scenarios injected on last day ---
    attack_day = now - timedelta(days=1)

    # Attack 1: Rare chain user->WS-03 then WS-03 RDP -> APP-02 -> DB-01 (multi-hop)
    add(attack_day + timedelta(hours=20, minutes=5), src_user="alice", dst_device="WS-03", protocol="AUTH", auth_type="NTLM", is_admin=0)  # rare auth + NTLM
    add(attack_day + timedelta(hours=20, minutes=12), src_device="WS-03", dst_device="APP-02", protocol="RDP")
    add(attack_day + timedelta(hours=20, minutes=22), src_device="APP-02", dst_device="DB-01", protocol="SSH")  # sensitive dest

    # Attack 2: Sudden RDP spread from WS-02 to multiple hosts (wormy behavior)
    add(attack_day + timedelta(hours=21, minutes=0), src_user="bob", dst_device="WS-02", protocol="AUTH", auth_type="Kerberos")
    for i, dst in enumerate(["WS-01", "WS-03", "APP-01"]):
        add(attack_day + timedelta(hours=21, minutes=5 + i * 2), src_device="WS-02", dst_device=dst, protocol="RDP")

    # Attack 3: Privilege + movement combo to DC-01 (cross-segment)
    add(attack_day + timedelta(hours=22, minutes=10), src_user="dana", dst_device="WS-04", protocol="AUTH", auth_type="Password", is_admin=1)
    add(attack_day + timedelta(hours=22, minutes=18), src_device="WS-04", dst_device="APP-01", protocol="RDP")
    add(attack_day + timedelta(hours=22, minutes=30), src_device="APP-01", dst_device="DC-01", protocol="SMB")  # DC segment

    return pd.DataFrame(rows).sort_values("ts").reset_index(drop=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True, help="Output CSV path")
    ap.add_argument("--days", type=int, default=14)
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()

    df = generate(days=args.days, seed=args.seed)
    df.to_csv(args.out, index=False)
    print(f"Wrote {len(df)} events to {args.out}")


if __name__ == "__main__":
    main()
