"""Suspicious features of a line and the optional predetector (``rules.predetector``).

Every line that passes the protocol filter gets ``tunframe.suspicious``: one
flag per feature, from TunFrame's own name check and the collector's
``suspicious`` transform (thresholds in docker/dns-collector/config/config.yml,
the collector's defaults):

================== ======================================================
non_dns_character  ``query_name_problem()`` on the lossless query name
long_domain        collector ``long-domain``: name longer than the threshold
large_packet       collector ``large-pkt``: packet larger than the threshold
uncommon_qtypes    collector ``uncommon-qtypes``: query type not in the list
excessive_labels   collector ``excessive-number-labels``: too many labels
unallowed_chars    collector ``unallowed-chars``: ``"``, ``==``, ``/``, ``:``
high_entropy       collector ``high-entropy``: name or a label of at least
                   8 characters above the entropy threshold
================== ======================================================

``slow-domain`` and ``malformed-pkt`` are not taken over (latency is not a
property of the name; malformed packets are handled by the protocol filter).

``rules.predetector.mode``:

* ``off`` (default): the features are only recorded.
* ``predetector``: a wartime line with a feature from ``alarm_on`` flags its
  registered domain for every detector (``Detector.flag_malformed()``) and
  does not reach ``detect()``; it is still counted and leaks like any line.
  Such lines are dropped in peacetime, so they never end up in an allowlist.
  With the default ``alarm_on: [non_dns_character]`` this is TunFrame's
  former malformed-name rule.
* ``detector``: the pseudo-detector ``RulesSuspicious`` alarms on such lines
  for itself only; every line reaches every detector.
"""
from collections import Counter
from dataclasses import dataclass, field

from detection.detector_base.detector_base import Detector
from detection.detector_base.feature_extraction import get_registered_domain, json_safe_get

# TunFrame feature name -> field of the collector's suspicious transform (None: computed here).
FEATURES = {
    "non_dns_character": None,
    "long_domain": "long-domain",
    "large_packet": "large-pkt",
    "uncommon_qtypes": "uncommon-qtypes",
    "excessive_labels": "excessive-number-labels",
    "unallowed_chars": "unallowed-chars",
    "high_entropy": "high-entropy",
}
MODES = ("off", "predetector", "detector")
DEFAULT_ALARM_ON = ("non_dns_character",)


@dataclass(frozen=True)
class Rules:
    """``rules`` of config.yaml, validated (see ``parse_rules()``)."""
    block_after: int = 3
    mode: str = "off"
    alarm_on: tuple = DEFAULT_ALARM_ON

    def triggered(self, features: dict) -> list:
        """Features of ``alarm_on`` that the line has."""
        return [f for f in self.alarm_on if features.get(f)]

    def as_dict(self) -> dict:
        return {"block_after": self.block_after, "predetector": {"mode": self.mode, "alarm_on": list(self.alarm_on)}}


def parse_rules(block_after=None, mode=None, alarm_on=None) -> Rules:
    """Validate the ``rules`` keys; ``None`` means the default.

    ``mode: off`` unquoted is the boolean ``false`` in YAML and accepted as ``off``.

    Raises:
        ValueError: For a ``block_after`` that is not an integer >= 0, an
            unknown mode, or an ``alarm_on`` that is not a non-empty list of
            known features.
    """
    if block_after is None:
        block_after = Rules.block_after
    if isinstance(block_after, bool) or not isinstance(block_after, int) or block_after < 0:
        raise ValueError(f"rules.block_after must be an integer >= 0 (0 = no domain block), got {block_after!r}")
    if mode is None or mode is False:
        mode = "off"
    if not isinstance(mode, str) or mode.strip().lower() not in MODES:
        raise ValueError(f"rules.predetector.mode must be one of {', '.join(MODES)}, got {mode!r}")
    mode = mode.strip().lower()
    if alarm_on is None:
        alarm_on = DEFAULT_ALARM_ON
    if isinstance(alarm_on, str) or not isinstance(alarm_on, (list, tuple)) or not alarm_on:
        raise ValueError(f"rules.predetector.alarm_on must be a non-empty list of features, got {alarm_on!r}")
    unknown = [f for f in alarm_on if f not in FEATURES]
    if unknown:
        raise ValueError(f"rules.predetector.alarm_on: unknown feature(s) {unknown}; "
                         f"known: {', '.join(FEATURES)}")
    return Rules(block_after, mode, tuple(dict.fromkeys(alarm_on)))


def annotate_suspicious(event: dict, name_problem) -> dict:
    """Set ``tunframe.suspicious`` of ``event`` (one flag per feature) and return it.

    ``name_problem``: ``query_name_problem()`` of the lossless query name.
    """
    collector = event.get("suspicious")
    if not isinstance(collector, dict):
        collector = {}
    features = {name: (name_problem == "non_dns_character" if key is None else collector.get(key) is True)
                for name, key in FEATURES.items()}
    tunframe = event.get("tunframe")
    if not isinstance(tunframe, dict):
        tunframe = event["tunframe"] = {}
    tunframe["suspicious"] = features
    return features


@dataclass
class SuspiciousCounts:
    """Lines per suspicious feature in one window, split into tunnel and benign lines."""
    tunneling_domains: set = field(default_factory=set)
    tunnel: Counter = field(default_factory=Counter)
    benign: Counter = field(default_factory=Counter)
    lines: int = 0

    def add(self, features: dict, domain: str) -> bool:
        """Count the line's features; True if it has any."""
        side = self.tunnel if domain in self.tunneling_domains else self.benign
        active = [f for f, on in features.items() if on]
        for f in active:
            side[f] += 1
        self.lines += bool(active)
        return bool(active)

    def as_counts(self) -> dict:
        return {"suspicious_lines": self.lines,
                "suspicious_features": {f: {"tunnel": self.tunnel[f], "benign": self.benign[f]} for f in FEATURES}}


class RulesSuspicious(Detector):
    """Pseudo-detector of ``rules.predetector.mode: detector``.

    Alarms on the registered domain of every line with a feature from
    ``alarm_on`` (``tunframe.suspicious``), for itself only. Loaded in addition
    to ``detectors.active``; it goes through peacetime, allowlists and resets
    like every detector.
    """

    def __init__(self, alarm_on=DEFAULT_ALARM_ON):
        self.alarm_on = tuple(alarm_on)
        super().__init__()

    def detect(self, logline: dict):
        features = json_safe_get(logline, "tunframe.suspicious") or {}
        if any(features.get(f) for f in self.alarm_on):
            self.alarms.add(get_registered_domain(logline))
