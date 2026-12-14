"""Common shapes shared by the parsers, dedupe step, and scorer."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

CRITICALITIES = ("low", "medium", "high", "critical")
INTERNET_EXPOSURES = frozenset({"internet", "external", "public"})


class InputError(ValueError):
    """Malformed or invalid input data. The CLI reports it and exits 2."""


def require_bool(value: object, where: str) -> bool:
    """Accept only a real JSON boolean; "false", 0, 1, null, etc. are rejected."""
    if not isinstance(value, bool):
        raise InputError(f"{where}: expected true or false (a JSON boolean), got {value!r}")
    return value


def validate_epss(value: object, where: str) -> float | None:
    """EPSS is a probability: None (unknown) or a finite real number in [0, 1]."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise InputError(f"{where}: epss must be a number between 0 and 1, got {value!r}")
    if not math.isfinite(value) or not 0.0 <= value <= 1.0:
        raise InputError(f"{where}: epss must be a finite number between 0 and 1, got {value!r}")
    return float(value)


_NUMBER_RE = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")


def validate_cvss_number(value: object, where: str) -> float | None:
    """JSON CVSS: None (unknown) or a real finite number in [0, 10]. No strings or bools."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise InputError(f"{where}: cvss must be a number between 0 and 10, got {value!r}")
    if not math.isfinite(value) or not 0.0 <= value <= 10.0:
        raise InputError(f"{where}: cvss must be a finite number between 0 and 10, got {value!r}")
    return float(value)


def parse_cvss_text(value: str | None, where: str) -> float | None:
    """CSV/XML CVSS: empty/absent is unknown; otherwise a plain decimal literal in [0, 10].

    Strict: no 'nan'/'inf', no hex, no underscores, no thousands separators.
    """
    text = (value or "").strip()
    if not text:
        return None
    if not _NUMBER_RE.fullmatch(text):
        raise InputError(f"{where}: cvss must be a number between 0 and 10, got {text!r}")
    score = float(text)
    if not math.isfinite(score) or not 0.0 <= score <= 10.0:
        raise InputError(f"{where}: cvss must be a finite number between 0 and 10, got {text!r}")
    return score


def require_object(value: object, where: str) -> dict:
    if not isinstance(value, dict):
        raise InputError(f"{where}: expected a JSON object, got {type(value).__name__}")
    return value


def require_list(value: object, where: str) -> list:
    if not isinstance(value, list):
        raise InputError(f"{where}: expected a JSON list, got {type(value).__name__}")
    return value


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
    def from_dict(cls, data: object) -> "AssetInfo":
        data = require_object(data, "asset row")
        asset_id = data.get("id")
        if not isinstance(asset_id, str) or not asset_id.strip():
            raise InputError(f"asset row: 'id' must be a non-empty string, got {asset_id!r}")
        where = f"asset {asset_id!r}"
        criticality = str(data.get("criticality", "medium")).lower()
        if criticality not in CRITICALITIES:
            raise InputError(f"{where}: criticality must be one of {CRITICALITIES}")
        exposure = str(data.get("exposure", "")).lower()
        flag = (
            require_bool(data["internet_facing"], f"{where}: internet_facing")
            if "internet_facing" in data
            else False
        )
        aliases = require_list(data.get("aliases", []), f"{where}: aliases")
        return cls(
            id=asset_id,
            authorized=(
                require_bool(data["authorized"], f"{where}: authorized")
                if "authorized" in data
                else False
            ),
            criticality=criticality,
            internet_facing=flag or exposure in INTERNET_EXPOSURES,
            owner=data.get("owner"),
            aliases=tuple(str(a) for a in aliases),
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
