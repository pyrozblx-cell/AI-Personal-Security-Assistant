from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    """A single deduplicatable risk indicator produced by a heuristic rule."""

    code: str
    weight: int
    message: str
