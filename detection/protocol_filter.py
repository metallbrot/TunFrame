"""Protocol filter: lines a standard-conforming resolver would not accept never reach the evaluation.

Always on. A line **violates the protocol** if

* the collector marked the packet as malformed (``dns.malformed-packet``),
  except a truncated response (``qr`` and ``tc``), whose missing records are
  expected,
* its OPCODE is 3 or 7-15 (unassigned), or
* it is a standard query (OPCODE 0) with more than one question
  (``dns.qdcount`` > 1).

Such a line is dropped before anything else sees it: no ``detect()``, no
window counter, no leak, no Paxson bound; only the filter's own statistics
count it. Once ``block_after`` consecutive queries of a registered domain (or
``block_after`` consecutive responses for it) violate the protocol, every
further line of that domain is dropped for the rest of the window: the tool's
transfer is broken off. A conforming query resets the query streak, a
conforming response the response streak; queries and responses are counted
apart, so a well-formed error response to a malformed query cannot reset the
streak. Blocks never raise an alarm and are lifted at the next window. See
documentation/detectors.md.
"""
from collections import Counter
from datetime import datetime
import logging

from detection.detector_base.feature_extraction import is_response, json_safe_get, printable

logger = logging.getLogger('dns_detector')

# OPCODE 3 and 7-15 are unassigned (IANA DNS parameters).
VIOLATION_OPCODES = frozenset({3, *range(7, 16)})
DEFAULT_BLOCK_AFTER = 3

# Lines dropped by every filter since the process started, for the live metrics (metrics.jsonl):
# pv: protocol violations, bl: lines of blocked domains, sf: lines with a suspicious feature.
# All keys exist from the start, so the sampler thread can copy it while the loops count.
LIVE = Counter({"pv": 0, "bl": 0, "sf": 0})


def _int(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value)
    return None


def protocol_violation(event: dict):
    """Which protocol rule the line breaks (``malformed_packet``, ``opcode``, ``qdcount``), or ``None``."""
    if json_safe_get(event, "dns.malformed-packet") is True:
        if not (is_response(event) and json_safe_get(event, "dns.flags.tc") is True):
            return "malformed_packet"
    opcode = _int(json_safe_get(event, "dns.opcode"))
    if opcode in VIOLATION_OPCODES:
        return "opcode"
    qdcount = _int(json_safe_get(event, "dns.qdcount"))
    if opcode == 0 and qdcount is not None and qdcount > 1:
        return "qdcount"
    return None


class ProtocolFilter:
    """Protocol filter and domain block of one window (or of peacetime).

    Args:
        block_after: Consecutive violating queries (or responses) of one
            registered domain after which the domain is blocked for the rest
            of the window; 0 disables blocks.
        tunneling_domains: The window's tunneling domains, for the statistics
            and ``all_tunnels_blocked()``.
    """

    def __init__(self, block_after: int = DEFAULT_BLOCK_AFTER, tunneling_domains=()):
        self.block_after = block_after
        self.tunneling_domains = set(tunneling_domains)
        self.violations = Counter()       # violating lines per registered domain (in total)
        self.streaks = Counter()          # (domain, is_response) -> consecutive violating lines
        self.by_kind = Counter()          # violating lines per rule
        self.blocked = {}                 # domain -> {"domain", "time", "tunnel", "violations"}
        self.violation_lines = 0
        self.blocked_lines = 0

    def check(self, event: dict, domain: str):
        """Return why the line is dropped (``protocol_violation``, ``domain_blocked``) or ``None``."""
        if domain and domain in self.blocked:
            self.blocked_lines += 1
            LIVE["bl"] += 1
            return "domain_blocked"
        kind = protocol_violation(event)
        streak = (domain, is_response(event))
        if kind is None:
            if domain:
                self.streaks.pop(streak, None)   # a conforming line ends its streak
            return None
        self.violation_lines += 1
        self.by_kind[kind] += 1
        LIVE["pv"] += 1
        if domain:
            self.violations[domain] += 1
            self.streaks[streak] += 1
            if self.block_after and self.streaks[streak] >= self.block_after:
                self._block(event, domain, self.streaks[streak])
        return "protocol_violation"

    def _block(self, event: dict, domain: str, streak: int) -> None:
        tunnel = domain in self.tunneling_domains
        self.blocked[domain] = {
            "domain": domain,
            "time": json_safe_get(event, "dnstap.timestamp-rfc3339ns") or datetime.now().isoformat(),
            "tunnel": tunnel,
            "violations": self.violations[domain],
        }
        log = logger.warning if tunnel else logger.info
        log(f"[!] {printable(domain)} blocked for the rest of the window after {streak} consecutive "
            f"protocol violations{' (tunneling domain)' if tunnel else ''}")

    def all_tunnels_blocked(self) -> bool:
        """True once every tunneling domain of the window is blocked (False without any)."""
        return bool(self.tunneling_domains) and self.tunneling_domains <= set(self.blocked)

    def as_counts(self) -> dict:
        """Fields for ``dataset_statistics``."""
        return {
            "protocol_violation_lines": self.violation_lines,
            "protocol_violations_by_rule": dict(self.by_kind),
            "domain_blocked_lines": self.blocked_lines,
            "blocked_domains": sorted(self.blocked.values(), key=lambda b: (not b["tunnel"], b["time"], b["domain"])),
        }
