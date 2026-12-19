"""The ``network_model`` block and ``detectors.cache_filter`` of config.yaml.

The model (documentation/network-model.md): stub clients in ``CLIENT_NETWORK``
query one internal recursive resolver, and the monitor sits on the link between
them. ``parse_network_model()`` validates the settings; the addresses are the
ones docker/docker-compose.yml assigns.
"""
import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path

CLIENT_NETWORK = ipaddress.ip_network("172.16.0.0/16")
GATEWAY_IP = "172.16.0.1"
RESOLVER_IP = "172.16.0.2"
TUNNEL_CLIENT_IP = "172.16.40.40"   # dnsexfiltrator-client; the chosen benign host gets the same address

HOST_SELECTIONS = ("iqr", "random", "fixed")
CACHE_FILTERS = ("per_detector", "all", "none")


@dataclass(frozen=True)
class NetworkModel:
    """Validated settings, see documentation/configuration.md#network_model."""
    remap: bool = True
    seed: int = 42
    host_selection: str = "iqr"
    fixed_host: str = ""
    shadow_cache: bool = True
    validate_live: bool = True
    flush_all_caches: bool = True
    cache_filter: str = "per_detector"

    @property
    def effective_cache_filter(self) -> str:
        """``cache_filter``, or ``none`` without a shadow cache (nothing is annotated then)."""
        return self.cache_filter if self.shadow_cache else "none"


def _mapping(value, key: str, known) -> dict:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"{key} must be a mapping; got {value!r}")
    unknown = sorted(set(map(str, value)) - set(known))
    if unknown:
        raise ValueError(f"{key}: unknown key(s) {', '.join(unknown)}; allowed: {', '.join(known)}")
    return value


def _bool(block: dict, key: str, where: str) -> bool:
    value = block.get(key)
    if value is None:
        return True
    if not isinstance(value, bool):
        raise ValueError(f"{where}.{key} must be true or false; got {value!r}")
    return value


def _choice(value, key: str, allowed: tuple) -> str:
    if value is None:
        return allowed[0]
    if isinstance(value, str) and value.strip().lower() in allowed:
        return value.strip().lower()
    raise ValueError(f"{key} must be one of {', '.join(allowed)}; got {value!r}")


def parse_network_model(cfg: dict) -> NetworkModel:
    """Validate ``network_model`` and ``detectors.cache_filter``; unset keys get their defaults.

    Raises:
        ValueError: Unknown key, wrong type or value, or ``host_selection: fixed`` without a valid ``fixed_host``.
    """
    block = _mapping((cfg or {}).get("network_model"), "network_model", ("remap", "shadow_cache", "flush_all_caches"))
    remap = _mapping(block.get("remap"), "network_model.remap", ("enabled", "seed", "host_selection", "fixed_host"))
    shadow = _mapping(block.get("shadow_cache"), "network_model.shadow_cache", ("enabled", "validate_live"))

    seed = remap.get("seed")
    seed = 42 if seed is None else seed
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise ValueError(f"network_model.remap.seed must be an integer; got {seed!r}")
    selection = _choice(remap.get("host_selection"), "network_model.remap.host_selection", HOST_SELECTIONS)
    fixed_host = remap.get("fixed_host") or ""
    if selection == "fixed" or fixed_host:
        try:
            fixed_host = str(ipaddress.IPv4Address(fixed_host))
        except ValueError:
            raise ValueError("network_model.remap.fixed_host must be the IPv4 address of a client in the benign pcap "
                             f"(as recorded); got {fixed_host!r}") from None
    detectors = (cfg or {}).get("detectors")
    cache_filter = detectors.get("cache_filter") if isinstance(detectors, dict) else None
    return NetworkModel(
        remap=_bool(remap, "enabled", "network_model.remap"), seed=seed, host_selection=selection,
        fixed_host=fixed_host,
        shadow_cache=_bool(shadow, "enabled", "network_model.shadow_cache"),
        validate_live=_bool(shadow, "validate_live", "network_model.shadow_cache"),
        flush_all_caches=_bool(block, "flush_all_caches", "network_model"),
        cache_filter=_choice(cache_filter, "detectors.cache_filter", CACHE_FILTERS),
    )


@dataclass(frozen=True)
class CacheLimits:
    """The cache limits of the resolver, in seconds (the defaults are BIND's)."""
    max_ttl: int = 604800
    max_ncache_ttl: int = 10800


_DURATION = re.compile(r"(\d+)([smhdw]?)", re.IGNORECASE)
_UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def read_cache_limits(conf_path) -> CacheLimits:
    """Read ``max-cache-ttl`` and ``max-ncache-ttl`` from a named.conf (template), e.g. ``3600`` or ``1h30m``.

    Raises:
        ValueError: A limit that is not a BIND duration.
    """
    text = Path(conf_path).read_text()
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    text = re.sub(r"(#|//).*", "", text)
    limits = {}
    for option, name in (("max-cache-ttl", "max_ttl"), ("max-ncache-ttl", "max_ncache_ttl")):
        match = re.search(rf"(?<![\w-]){option}\s+([^;]+);", text)
        if not match:
            continue
        value = match.group(1).strip()
        if not re.fullmatch(f"(?:{_DURATION.pattern})+", value, re.IGNORECASE):
            raise ValueError(f"{conf_path}: cannot read {option} {value!r}")
        limits[name] = sum(int(n) * _UNITS[unit.lower()] for n, unit in _DURATION.findall(value))
    return CacheLimits(**limits)
