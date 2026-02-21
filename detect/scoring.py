from __future__ import annotations

from dataclasses import dataclass
from typing import List, Tuple


@dataclass
class ScoreResult:
    score: int
    reasons: List[str]


def score_path(
    hop_count: int,
    rare_edges: int,
    admin_involved: bool,
    max_sensitivity: int,
    cross_segment: bool,
    cred_reuse_signal: bool,
) -> ScoreResult:
    score = 0
    reasons: List[str] = []

    if hop_count >= 2:
        add = 15 * (hop_count - 1)
        score += add
        reasons.append(f"Multi-hop pivot path length={hop_count} (+{add})")

    if rare_edges > 0:
        add = min(30, 15 * rare_edges)
        score += add
        reasons.append(f"Contains {rare_edges} rare movement edges (+{add})")

    if admin_involved:
        score += 25
        reasons.append("Admin privilege observed in chain (+25)")

    if max_sensitivity > 0:
        add = 10 * max_sensitivity  # 1->10, 2->20, 3->30
        score += add
        reasons.append(f"Destination sensitivity max={max_sensitivity} (+{add})")

    if cross_segment:
        score += 15
        reasons.append("Cross-segment traversal observed (+15)")

    if cred_reuse_signal:
        score += 20
        reasons.append("Credential reuse / alternate auth signal (+20)")

    score = max(0, min(100, score))
    return ScoreResult(score=score, reasons=reasons)
