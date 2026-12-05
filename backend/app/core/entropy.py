from __future__ import annotations

import math
from collections import Counter
from pathlib import Path


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte [0.0, 8.0] for a byte buffer."""
    total = len(data)
    if total == 0:
        return 0.0
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        prob = count / total
        entropy -= prob * math.log2(prob)
    return round(entropy, 6)


def file_entropy(path: Path) -> float:
    """Compute Shannon entropy in bits per byte for a file on disk."""
    return shannon_entropy(path.read_bytes())
