from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import dotenv_values

from . import __version__

# Sent with every outbound request, to the services queried and to the sites
# scanned: names the tool, its version and where to find out more. It said
# "urlreporter/0.1" through every release up to 1.1.1.
DEFAULT_USER_AGENT = f"urlreporter/{__version__} (+https://urlreporter.com)"


@dataclass
class Config:
    enabled: dict[str, bool]
    timeout_seconds: int
    ssl_labs_use_cache: bool
    user_agent: str
    stats_hide_hostnames: bool
    ga_measurement_id: str
    source_files: list[Path]
    # SSRF_EXTRA_BLOCKED: public ranges the web surface refuses to scan.
    ssrf_extra_blocked: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = field(
        default_factory=tuple)
    # STATS_ENABLED=false turns /stats and its two exports into 404s.
    stats_enabled: bool = True


def _as_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


_RECOGNIZED_KEYS: tuple[str, ...] = (
    "SCANNER_SSL_LABS",
    "SCANNER_MOZILLA_OBSERVATORY",
    "SCANNER_SECURITY_HEADERS",
    "SCANNER_INTERNETNL",
    "SCANNER_HSTS_PRELOAD",
    "SCANNER_CRTSH",
    "SCANNER_CAA",
    "SCANNER_DNSSEC",
    "SCANNER_HTTPS_REDIRECT",
    "SCANNER_DOS_POSTURE",
    "SCANNER_EMAIL_AUTH",
    "SCANNER_SECURITY_TXT",
    "SCANNER_RPKI",
    "SCAN_TIMEOUT_SECONDS",
    "SSL_LABS_USE_CACHE",
    "HTTP_USER_AGENT",
    "STATS_HIDE_HOSTNAMES",
    "STATS_ENABLED",
    "GA_MEASUREMENT_ID",
    "SSRF_EXTRA_BLOCKED",
)


def _parse_networks(value: str | None) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """SSRF_EXTRA_BLOCKED: addresses or CIDR ranges, separated by commas or
    spaces. A bad entry raises rather than being skipped: a typo here would
    otherwise leave the address it meant to block open, with nothing to say so."""
    networks = []
    for entry in (value or "").replace(",", " ").split():
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError as e:
            raise ValueError(f"SSRF_EXTRA_BLOCKED: {entry!r} is not an address or range ({e}).") from e
    return tuple(networks)


def load_config(config_path: Path | None = None) -> Config:
    """Load config.env (and config.env.local override if present).

    Lookup order:
      1. Explicit path passed via --config (highest priority).
      2. ./config.env.local
      3. ./config.env
      4. <package_dir>/../config.env (when run from elsewhere)
    Process environment variables override file values.
    """
    candidates: list[Path] = []
    if config_path is not None:
        candidates.append(config_path)
    cwd = Path.cwd()
    candidates.append(cwd / "config.env.local")
    candidates.append(cwd / "config.env")
    pkg_default = Path(__file__).resolve().parent.parent / "config.env"
    if pkg_default not in candidates:
        candidates.append(pkg_default)

    merged: dict[str, str | None] = {}
    used: list[Path] = []
    # Read in reverse priority so higher-priority entries overwrite.
    for path in reversed(candidates):
        if path.exists() and path.is_file():
            values = dotenv_values(path)
            merged.update(values)
            used.append(path)
    # Process environment overrides everything, even for keys absent from all files.
    for k in _RECOGNIZED_KEYS:
        if k in os.environ:
            merged[k] = os.environ[k]

    enabled = {
        "ssl_labs": _as_bool(merged.get("SCANNER_SSL_LABS"), True),
        "mozilla_observatory": _as_bool(merged.get("SCANNER_MOZILLA_OBSERVATORY"), True),
        "security_headers": _as_bool(merged.get("SCANNER_SECURITY_HEADERS"), True),
        "internetnl": _as_bool(merged.get("SCANNER_INTERNETNL"), True),
        "hsts_preload": _as_bool(merged.get("SCANNER_HSTS_PRELOAD"), True),
        "crtsh": _as_bool(merged.get("SCANNER_CRTSH"), True),
        "caa": _as_bool(merged.get("SCANNER_CAA"), True),
        "dnssec": _as_bool(merged.get("SCANNER_DNSSEC"), True),
        "https_redirect": _as_bool(merged.get("SCANNER_HTTPS_REDIRECT"), True),
        "dos_posture": _as_bool(merged.get("SCANNER_DOS_POSTURE"), True),
        "email_auth": _as_bool(merged.get("SCANNER_EMAIL_AUTH"), True),
        "security_txt": _as_bool(merged.get("SCANNER_SECURITY_TXT"), True),
        "rpki": _as_bool(merged.get("SCANNER_RPKI"), True),
    }

    try:
        timeout = int(merged.get("SCAN_TIMEOUT_SECONDS") or 180)
    except ValueError:
        timeout = 180
    if timeout < 10:
        timeout = 10

    return Config(
        enabled=enabled,
        timeout_seconds=timeout,
        ssl_labs_use_cache=_as_bool(merged.get("SSL_LABS_USE_CACHE"), True),
        user_agent=(merged.get("HTTP_USER_AGENT") or "").strip() or DEFAULT_USER_AGENT,
        stats_hide_hostnames=_as_bool(merged.get("STATS_HIDE_HOSTNAMES"), False),
        stats_enabled=_as_bool(merged.get("STATS_ENABLED"), True),
        ga_measurement_id=(merged.get("GA_MEASUREMENT_ID") or "").strip(),
        source_files=used,
        ssrf_extra_blocked=_parse_networks(merged.get("SSRF_EXTRA_BLOCKED")),
    )
