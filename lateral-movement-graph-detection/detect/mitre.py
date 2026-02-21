from __future__ import annotations

def map_mitre(protocols: set[str], cred_reuse: bool) -> list[str]:
    techniques = []
    # Remote Services
    if protocols.intersection({"RDP", "SSH", "SMB"}):
        techniques.append("T1021")  # Remote Services
    # Alternate Auth Material (simple demo signal)
    if cred_reuse:
        techniques.append("T1550")
    return techniques
