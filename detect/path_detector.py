from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Tuple, Iterable

import networkx as nx

from baseline.model import BaselineModel
from detect.mitre import map_mitre
from detect.scoring import score_path


@dataclass
class Alert:
    start_ts: str
    end_ts: str
    user: str
    path: List[str]  # node ids
    score: int
    reasons: List[str]
    mitre: List[str]

    def to_dict(self) -> Dict:
        return {
            "start_ts": self.start_ts,
            "end_ts": self.end_ts,
            "user": self.user,
            "path": self.path,
            "score": self.score,
            "reasons": self.reasons,
            "mitre": self.mitre,
        }


def _is_user(node: str) -> bool:
    return node.startswith("user:")


def _is_device(node: str) -> bool:
    return node.startswith("device:")


def _strip(prefix_node: str) -> str:
    return prefix_node.split(":", 1)[1] if ":" in prefix_node else prefix_node


def detect_in_window(
    H: nx.MultiDiGraph,
    baseline: BaselineModel,
    start_ts,
    end_ts,
    hop_limit: int = 4,
    rare_threshold: float = 0.01,
    min_score: int = 40,
) -> List[Alert]:
    alerts: List[Alert] = []

    users = [n for n in H.nodes if _is_user(n)]
    for u in users:
        # gather devices reached from this user by AUTH edges in this window
        first_hops = [v for v in H.successors(u) if _is_device(v)]
        for d0 in first_hops:
            # explore paths from d0 to other devices up to hop_limit-1
            # We use simple BFS over device graph within window.
            for target in [n for n in H.nodes if _is_device(n) and n != d0]:
                try:
                    # This finds a shortest path in the directed subgraph
                    path_nodes = nx.shortest_path(H, source=u, target=target)
                except nx.NetworkXNoPath:
                    continue

                # enforce hop limit (count device hops excluding the user node)
                device_hops = sum(1 for n in path_nodes if _is_device(n))
                if device_hops > hop_limit:
                    continue
                if device_hops < 2:
                    continue  # need at least user->device->device

                # analyze path edges
                protocols = set()
                rare_edges = 0
                admin_involved = False
                max_sens = 0
                segments = set()
                cred_reuse_signal = False

                for a, b in zip(path_nodes, path_nodes[1:]):
                    # pick all parallel edges between a and b in this window subgraph
                    edata_all = H.get_edge_data(a, b, default={})
                    for _, edata in edata_all.items():
                        proto = str(edata.get("type", "")).upper()
                        protocols.add(proto)

                        dst_seg = str(edata.get("dst_segment", ""))
                        if dst_seg:
                            segments.add(dst_seg)

                        max_sens = max(max_sens, int(edata.get("dst_sensitivity", 0)))

                        if proto == "AUTH":
                            admin_involved = admin_involved or bool(int(edata.get("is_admin", 0)))
                            # toy signal: NTLM in weird chains can indicate replay / reuse
                            at = str(edata.get("auth_type", "")).upper()
                            if at in {"NTLM", "PASSWORD"} and device_hops >= 3:
                                cred_reuse_signal = True

                            # rarity for user->device
                            pu = baseline.p_user_device_auth(_strip(a), _strip(b))
                            if pu < rare_threshold:
                                rare_edges += 1
                        else:
                            # rarity for device->device by protocol
                            ps = baseline.p_dev_dev(_strip(a), _strip(b), proto)
                            if ps < rare_threshold:
                                rare_edges += 1

                    # only evaluate once per hop; parallel edges in same window are rare in demo
                    break

                cross_segment = len(segments) >= 2

                score_res = score_path(
                    hop_count=device_hops,
                    rare_edges=rare_edges,
                    admin_involved=admin_involved,
                    max_sensitivity=max_sens,
                    cross_segment=cross_segment,
                    cred_reuse_signal=cred_reuse_signal,
                )

                if score_res.score < min_score:
                    continue

                mitre = map_mitre(protocols, cred_reuse_signal)

                alerts.append(
                    Alert(
                        start_ts=start_ts.isoformat(),
                        end_ts=end_ts.isoformat(),
                        user=_strip(u),
                        path=path_nodes,
                        score=score_res.score,
                        reasons=score_res.reasons,
                        mitre=mitre,
                    )
                )

    # de-dup: keep best score per (user, path)
    best = {}
    for a in alerts:
        key = (a.user, tuple(a.path))
        if key not in best or a.score > best[key].score:
            best[key] = a
    return sorted(best.values(), key=lambda x: x.score, reverse=True)
