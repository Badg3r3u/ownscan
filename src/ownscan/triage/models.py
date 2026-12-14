"""Common shapes shared by the parsers, dedupe step, and scorer."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

CRITICALITIES = ("low", "medium", "high", "critical")
INTERNET_EXPOSURES = frozenset({"internet", "external", "public"})


@dataclass(frozen=True)
class RawFinding:
    """One normalized finding from one scan source."""

    cve: str  # upper-case, e.g. "CVE-2024-3400"
    asset: str  # host name or IP exactly as the source reported it
    cvss: float | None  # 0.0-10.0, None when the source gave no usable score
    source: str  # "nessus" | "openvas" | "ownscan" | "csv"


@dataclass(frozen=True)
class AssetInfo:
    """One entry of the authorized asset list (asset_lookup output)."""

    id: str
    authorized: bool = False  # must be explicitly true; default is "not authorized"
    criticality: str = "medium"  # low | medium | high | critical
    internet_facing: bool = False
    owner: str | None = None
    aliases: tuple[str, ...] = field(default_factory=tuple)

    @classmethod
    def from_dict(cls, data: dict) -> "AssetInfo":
        criticality = str(data.get("criticality", "medium")).lower()
        if criticality not in CRITICALITIES:
            raise ValueError(
                f"asset {data.get('id')!r}: criticality must be one of {CRITICALITIES}"
            )
        exposure = str(data.get("exposure", "")).lower()
        internet = bool(data.get("internet_facing", False)) or exposure in INTERNET_EXPOSURES
        return cls(
            id=str(data["id"]),
            authorized=data.get("authorized") is True,
            criticality=criticality,
            internet_facing=internet,
            owner=data.get("owner"),
            aliases=tuple(str(a) for a in data.get("aliases", ())),
        )


def normalize_cve(value: str) -> str | None:
    match = CVE_RE.search(value or "")
    return match.group(0).upper() if match else None


def split_cves(value: str) -> list[str]:
    """Return every CVE id in a free-form string, upper-cased, order-preserving."""
    seen: dict[str, None] = {}
    for match in CVE_RE.findall(value or ""):
        seen.setdefault(match.upper(), None)
    return list(seen)


def parse_cvss(value: object) -> float | None:
    try:
        score = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    if score != score or not 0.0 <= score <= 10.0:  # NaN or out of range
        return None
    return score
