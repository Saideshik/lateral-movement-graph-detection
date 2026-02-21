from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict

import networkx as nx
import pandas as pd


@dataclass(frozen=True)
class GraphNode:
    node_id: str
    ntype: str  # user/device/service


def user_node(user: str) -> str:
    return f"user:{user}"


def device_node(dev: str) -> str:
    return f"device:{dev}"


def build_graph(events: pd.DataFrame) -> nx.MultiDiGraph:
    """Build a directed multigraph from normalized events."""
    G = nx.MultiDiGraph()

    def add_node(node_id: str, ntype: str, **attrs: Any) -> None:
        if node_id not in G:
            G.add_node(node_id, type=ntype, **attrs)

    def add_edge(src: str, dst: str, etype: str, ts, **attrs: Any) -> None:
        # key allows multiple edges between same nodes
        key = f"{etype}:{ts.isoformat()}"
        G.add_edge(src, dst, key=key, type=etype, ts=ts, **attrs)

    for _, e in events.iterrows():
        proto = str(e["protocol"]).upper().strip()
        ts = e["ts"]

        su = str(e.get("src_user", "")).strip()
        sd = str(e.get("src_device", "")).strip()
        dd = str(e.get("dst_device", "")).strip()

        if su:
            add_node(user_node(su), "user")
        if sd:
            add_node(device_node(sd), "device")
        if dd:
            add_node(device_node(dd), "device", segment=str(e.get("dst_segment", "")), sensitivity=int(e.get("dst_sensitivity", 0)))

        if proto == "AUTH" and su and dd:
            add_edge(
                user_node(su),
                device_node(dd),
                "AUTH",
                ts,
                auth_type=str(e.get("auth_type", "")),
                is_admin=int(e.get("is_admin", 0)),
                dst_segment=str(e.get("dst_segment", "")),
                dst_sensitivity=int(e.get("dst_sensitivity", 0)),
            )
        elif proto in {"RDP", "SSH", "SMB"} and sd and dd:
            add_edge(
                device_node(sd),
                device_node(dd),
                proto,
                ts,
                dst_segment=str(e.get("dst_segment", "")),
                dst_sensitivity=int(e.get("dst_sensitivity", 0)),
            )
        else:
            # ignore incomplete rows
            continue

    return G


def window_subgraph(G: nx.MultiDiGraph, start_ts, end_ts) -> nx.MultiDiGraph:
    """Extract subgraph containing only edges in [start_ts, end_ts)."""
    H = nx.MultiDiGraph()
    H.add_nodes_from(G.nodes(data=True))

    for u, v, k, data in G.edges(keys=True, data=True):
        ts = data.get("ts")
        if ts is None:
            continue
        if start_ts <= ts < end_ts:
            H.add_edge(u, v, key=k, **data)

    # drop isolated nodes for speed
    isolated = [n for n in H.nodes if H.degree(n) == 0]
    H.remove_nodes_from(isolated)
    return H
