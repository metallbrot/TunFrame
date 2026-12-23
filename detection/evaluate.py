"""Detector loading and the peacetime and wartime loops.

``load_detectors()`` imports the detector packages, ``run_peacetime()`` feeds
benign traffic to them, ``generate_allowlists()`` turns peacetime alarms into
allowlists, and ``run_wartime()`` feeds one window and evaluates every
detector on it. The phase stop events shared with ``main.py`` live here too.
"""
import copy
import os
import importlib
import inspect
import threading
import logging
from detection.detector_base.readfile import log_end_offset, readjson
from detection.detector_base.feature_extraction import (
    get_registered_domain, load_domain_list, is_response, get_fqdn,
    query_name_problem, has_empty_label, restore_raw_names, printable,
    is_dotted_label, line_channels, channel_total,
    DEFAULT_SUBDOMAIN_CASE, apply_subdomain_case_to_event,
)
from detection.detector_requirements import missing_requirements
from detection.exfil_payload import NET_DOWN_BYTES
from detection.predetector import Rules, SuspiciousCounts, annotate_suspicious
from detection.protocol_filter import ProtocolFilter, LIVE
from detection.shadow_cache import is_cached
import json

# Get the logger configured in main.py
logger = logging.getLogger('dns_detector')


def load_global_allowlist(allowlist_path: str, base_dir=None) -> set:
    """Load the global allowlist.

    Args:
        allowlist_path: Path to the allowlist file. Empty means no allowlist.
            A relative path is resolved against ``base_dir``.
        base_dir: Directory of the configuration file; relative paths are
            resolved against it instead of the working directory.

    Returns:
        set: Registered domains, see ``load_domain_list()``.

    Raises:
        FileNotFoundError: If the configured file does not exist.
    """
    if not allowlist_path:
        return set()
    path = allowlist_path
    if base_dir is not None and not os.path.isabs(path):
        path = os.path.join(str(base_dir), path)
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Global allowlist not found: {path}")
    global_allowlist = load_domain_list(path)
    logger.info(f"[+] Global allowlist: {len(global_allowlist)} domains from {path}")
    return global_allowlist


def save_results(results_file: str, results: list, metadata: dict) -> None:
    """Save one window's ``metadata`` and per-detector ``results`` to a JSON file."""
    output = {
        "metadata": metadata,
        "detectors": results
    }
    with open(results_file, 'w') as f:
        json.dump(output, f, indent=2)
    logger.info(f"[+] Results saved to {results_file}")


_printable = printable


def name_reasons(qname, domain: str, dotted_label: bool = False) -> list:
    """The name rules ``qname`` breaks, as recorded in ``dropped_names``."""
    reasons = []
    if query_name_problem(qname, dotted_label) == "non_dns_character":
        reasons.append("non-DNS character")
    if has_empty_label(qname):
        reasons.append("empty label")
    if not domain:
        reasons.append("no registered domain")
    return reasons


class DroppedNames:
    """Lines that were dropped, or that the predetector flagged, per registered domain.

    * ``protocol_violation`` / ``domain_blocked``: dropped by the protocol
      filter (``detection/protocol_filter.py``) before anything else.
    * Names with an empty label, or without a registered domain, are
      dropped for every detector, the ground-truth counts and the Paxson bound.
    * ``rules.predetector.mode: predetector``: lines with a feature from
      ``alarm_on`` are dropped in peacetime; in wartime they raise an alarm on
      their registered domain for every detector (``auto_alarm``) and are
      counted and enter the Paxson bound, but never reach ``detect()``. Only
      those whose name breaks a name rule are recorded here.

    This keeps, per registered domain, how many lines were affected, why, and
    a few names as captured, so a run shows afterwards which domains did not
    match the rules. ``log_summary()`` writes one line per phase to the run log.
    """
    NO_DOMAIN = "(no registered domain)"
    MAX_DOMAINS = 1000   # further domains are only counted (other_domains_lines)
    MAX_EXAMPLES = 5     # distinct names kept per domain

    def __init__(self, tunneling_domains=()):
        self.tunneling_domains = set(tunneling_domains)
        self.lines = self.queries = self.tunnel_lines = self.other_domains_lines = 0
        self.by_domain = {}

    def add(self, logline: dict, qname, domain: str, reasons, auto_alarm: bool = False) -> None:
        response = is_response(logline)
        tunnel = bool(domain) and domain in self.tunneling_domains
        self.lines += 1
        self.queries += not response
        self.tunnel_lines += tunnel
        key = domain or self.NO_DOMAIN
        entry = self.by_domain.get(key)
        if entry is None:
            if len(self.by_domain) >= self.MAX_DOMAINS:
                self.other_domains_lines += 1
                return
            entry = self.by_domain[key] = {"lines": 0, "queries": 0, "tunnel": tunnel, "reasons": {},
                                           "auto_alarm": False, "examples": []}
        entry["lines"] += 1
        entry["queries"] += not response
        entry["auto_alarm"] = entry["auto_alarm"] or auto_alarm
        # Every rule the line breaks is counted (a name can break two).
        for reason in reasons:
            entry["reasons"][reason] = entry["reasons"].get(reason, 0) + 1
        if isinstance(qname, str) and qname not in entry["examples"] and len(entry["examples"]) < self.MAX_EXAMPLES:
            entry["examples"].append(qname)

    def as_counts(self) -> dict:
        """Fields for ``dataset_statistics`` (domains with the most dropped lines first)."""
        ordered = dict(sorted(self.by_domain.items(), key=lambda kv: (not kv[1]["tunnel"], -kv[1]["lines"], kv[0])))
        return {"dropped_lines": self.lines, "dropped_queries": self.queries,
                "dropped_tunnel_lines": self.tunnel_lines, "dropped_other_domains_lines": self.other_domains_lines,
                "dropped_names": ordered}

    def log_summary(self, phase: str) -> None:
        if not self.lines:
            return
        top = ", ".join(f"{_printable(d)} ({e['lines']}{', tunnel' if e['tunnel'] else ''}"
                        f"{', flagged' if e['auto_alarm'] else ''})"
                        for d, e in list(self.as_counts()["dropped_names"].items())[:10])
        more = f", +{len(self.by_domain) - 10} more" if len(self.by_domain) > 10 else ""
        log = logger.warning if self.tunnel_lines else logger.info
        log(f"[!] {phase}: {self.lines} dropped or flagged lines ({self.queries} queries, "
            f"{len(self.by_domain)} domains, {self.tunnel_lines} lines to tunneling domains): {top}{more}")


def generate_allowlists(detectors: list, global_allowlist: set) -> None:
    """Generate and assign allowlists to detectors after peacetime.

    Only the allowlist outlives peacetime: ``main.py`` resets every detector
    before each window.
    """
    for detector in detectors:
        detector_name = type(detector).__name__
        # Get allowlist from detector's alarms (from peacetime)
        local_allowlist = detector.alarms
        detector.clear_window()
        detector.allowlist = local_allowlist.union(global_allowlist)
        logger.info(f"[+] {detector_name} allowlist size: {len(detector.allowlist)}")


# Allowlist variants of the benign-only window: the FPR each detector would have had without any
# allowlist, and with the global allowlist only (without its peacetime alarms).
ALLOWLIST_VARIANTS = ("no_allowlist", "global_allowlist")
VARIANT_FIELDS = ("fpr", "fp", "tn", "allowlist_size", "false_positives_list")


def allowlist_shadows(detectors: list, global_allowlist: set) -> tuple:
    """Copies of the detectors with smaller allowlists, fed the same lines as the detectors.

    Allowlisted domains never reach ``detect()``, so what a detector would
    have flagged without its allowlist is only known from a copy that runs
    without it. Each copy starts from the detector's current state (freshly
    reset for the window) and differs only in its allowlist. A variant whose allowlist
    equals the detector's own (no peacetime alarms, or an empty global
    allowlist) gets no copy.

    Returns:
        tuple: (shadows, plan). ``shadows``: the copies, to evaluate after
        the detectors in the same window. ``plan[i][variant]``: index of the
        copy in ``shadows`` for detector ``i``, ``-1`` if the detector's own
        result serves, ``None`` if the detector could not be copied.
    """
    variants = {"no_allowlist": set(), "global_allowlist": set(global_allowlist)}
    shadows, plan = [], []
    for detector in detectors:
        entry, made = {}, {}
        for variant in ALLOWLIST_VARIANTS:
            allowlist = variants[variant]
            key = frozenset(allowlist)
            if allowlist == detector.allowlist:
                entry[variant] = -1
            elif key in made:
                entry[variant] = made[key]
            else:
                own = detector.allowlist
                detector.allowlist = set()  # not copied: it is replaced anyway (and can be large)
                try:
                    shadow = copy.deepcopy(detector)
                except Exception as e:  # detector code: anything can fail to copy
                    logger.warning(f"[!] {type(detector).__name__} cannot be copied ({e}); "
                                   f"no FPR without allowlist for it")
                    shadow = None
                finally:
                    detector.allowlist = own
                if shadow is not None:
                    shadow.allowlist = set(allowlist)
                    shadows.append(shadow)
                made[key] = entry[variant] = len(shadows) - 1 if shadow is not None else None
        plan.append(entry)
    return shadows, plan


def attach_allowlist_variants(results: list, shadow_results: list, plan: list) -> None:
    """Add the allowlist variants of ``allowlist_shadows()`` to the detectors' results.

    Every result gets ``allowlist_variants`` (per variant ``VARIANT_FIELDS``,
    or ``None``) and the flat ``fpr_<variant>`` / ``fp_<variant>``.
    """
    for result, entry in zip(results, plan):
        variants = {}
        for variant in ALLOWLIST_VARIANTS:
            index = entry.get(variant)
            source = result if index == -1 else shadow_results[index] if index is not None else None
            variants[variant] = None if source is None else {k: source.get(k) for k in VARIANT_FIELDS}
            result[f"fpr_{variant}"] = None if source is None else source.get("fpr")
            result[f"fp_{variant}"] = None if source is None else source.get("fp")
        result["allowlist_variants"] = variants


def cache_filter_flags(detectors: list, mode: str) -> list:
    """Per detector: does it drop queries answered from the cache (``detectors.cache_filter``)?

    ``per_detector``: what the detector class says (``Detector.drops_cached_queries``);
    ``all`` / ``none``: every detector / none.
    """
    return [mode == "all" or (mode == "per_detector" and type(d).drops_cached_queries) for d in detectors]


# Values of a detector's result that the cache ablation compares.
ABLATION_FIELDS = ("precision", "recall", "f1", "fpr", "tp", "fp", "tn", "fn", "net_up_bytes", "net_down_bytes",
                   "detect_calls")


def run_cache_ablation(detectors: list, results: list, counts: dict, log_path, start_offset: int, end_offset: int,
                       tunneling_domains: set, global_allowlist: set, drop_cached: list, shadow, paxson,
                       payload=None, **kwargs) -> bool:
    """Evaluate a finished window a second time with the cache filter of every detector inverted.

    Reads the same part of the collector log again (nothing is replayed), with
    newly initialised detectors and the same allowlists. Every result gets
    ``cache_ablation``: ``{"with_filter": {...}, "without_filter": {...}}``
    with ``ABLATION_FIELDS``, and ``counts`` the window's Paxson bound for
    both. Both passes end at the same line. The window's own results are not
    changed. Without cached queries the filter has nothing to drop and the
    first pass counts for both.

    Args:
        detectors: The window's detectors; they are reset.
        results: Their results, extended in place.
        drop_cached: ``cache_filter_flags()`` of the window.
        shadow: The shadow cache as it was when the window started.
        paxson: New ``PaxsonWindow`` with the inverted filter.
        payload: New payload decoder, as in the window.
        kwargs: Further arguments of ``run_wartime()``, as in the window.

    Returns:
        bool: ``False`` if Ctrl+C ended the second pass; nothing is added then.
    """
    other, other_counts = results, counts
    if counts.get("cached_queries"):
        level, live = logger.level, dict(LIVE)
        logger.setLevel(logging.ERROR)   # its alarms and progress would read like a second window
        try:
            reset_wartime_stop()
            for detector in detectors:
                detector.reset()
            other, *_, other_counts = run_wartime(
                detectors, readjson(str(log_path), start_offset=start_offset, end_offset=end_offset),
                tunneling_domains, global_allowlist, payload=payload, paxson=paxson, stop_when_all_detected=False,
                shadow=shadow, drop_cached=[not drop for drop in drop_cached], **kwargs)
        finally:
            logger.setLevel(level)
            LIVE.clear()
            LIVE.update(live)
        if other_counts["interrupted"]:
            return False
    for result, second, dropped in zip(results, other, drop_cached):
        mine, theirs = ({key: r.get(key) for key in ABLATION_FIELDS} for r in (result, second))
        result["cache_ablation"] = {"with_filter": mine if dropped else theirs,
                                    "without_filter": theirs if dropped else mine}
    if paxson is not None:
        bounds = [c.get("paxson_bound_bytes") for c in (counts, other_counts)]
        with_filter, without = reversed(bounds) if paxson.cached_query_filter else bounds
        counts["paxson_bound_ablation"] = {"with_filter": with_filter, "without_filter": without}
    return True


def _drain_target(log_generator, what: str) -> int:
    """Where a phase that has ended must have read the log to: its size right now.

    A generator without ``path`` (tests) gives 0, so the phase ends at once.
    """
    path = getattr(log_generator, "path", None)
    target = log_end_offset(path) if path else 0
    behind = target - getattr(log_generator, "offset", target)
    logger.info(f"[+] {what} - finishing after catching up with the log ({max(behind, 0) / 1e6:.1f} MB behind)")
    return target


def _caught_up(log_generator, target: int) -> bool:
    return getattr(log_generator, "offset", target) >= target


def run_peacetime(detectors: list, log_generator, tunneling_domains: set,
                  subdomain_case: str = DEFAULT_SUBDOMAIN_CASE, rules: Rules = None,
                  shadow=None, drop_cached: list = None) -> tuple:
    """Run peacetime phase to build allowlists.

    Ends like a wartime window: when the phase timer sets
    ``peacetime_stop_event``, the loop still reads the log up to where it
    ended at that moment, so every line logged during peacetime builds the
    allowlists; ``request_peacetime_stop()`` (dashboard) ends it at once.
    Sets ``peacetime_done`` when the phase has finished. ``subdomain_case``
    and ``rules``: see ``run_wartime()``. The protocol filter and domain block
    work as in wartime; with ``rules.predetector.mode: predetector`` lines
    with a feature from ``alarm_on`` are dropped (no alarm, so they never end
    up in an allowlist). ``shadow`` and ``drop_cached``: see ``run_wartime()``.

    Returns:
        tuple: (peace_logcount, alldomains)
    """
    try:
        return _run_peacetime(detectors, log_generator, tunneling_domains, subdomain_case, rules or Rules(),
                              shadow, drop_cached or [False] * len(detectors))
    finally:
        peacetime_done.set()


def _run_peacetime(detectors: list, log_generator, tunneling_domains: set, subdomain_case: str,
                   rules: Rules, shadow, drop_cached: list) -> tuple:
    """Peacetime loop; see ``run_peacetime()``."""
    alldomains = set()
    peace_logcount = 0
    dropped = DroppedNames(tunneling_domains)
    protocol = ProtocolFilter(rules.block_after, tunneling_domains)
    
    # The caller clears peacetime_stop_event before arming the phase timer;
    # clearing it here would swallow a stop that was already signalled.
    drain_target = None
    while _peace_stop["reason"] is None:
        if drain_target is None and peacetime_stop_event.is_set():
            drain_target = _drain_target(log_generator, "Peacetime is up")
        if drain_target is not None and _caught_up(log_generator, drain_target):
            break
        try:
            logline = next(log_generator)
        except StopIteration:
            logger.warning(f"\n⚠ Log ended after {peace_logcount} lines")
            break
        
        # Idle poll: the reader yields None so the stop event is re-checked.
        # Idle after the timer means the log has been caught up.
        if logline is None:
            if drain_target is not None:
                break
            continue
        restore_raw_names(logline)
        if shadow is not None:
            shadow.annotate(logline)
        raw_qname = get_fqdn(logline)  # lossless, as on the wire, for the dropped-name record
        domain = get_registered_domain(logline)
        drop = protocol.check(logline, domain)
        if drop:
            dropped.add(logline, raw_qname, domain, [drop])
            continue
        apply_subdomain_case_to_event(logline, subdomain_case)
        # Same guard as run_wartime(): events without a query name are skipped.
        if get_fqdn(logline) is None:
            continue

        if domain in tunneling_domains:
            logger.warning(f"[!] WARNING! Tunneling domain {_printable(domain)} seen during peacetime!")

        dotted = is_dotted_label(logline)
        features = annotate_suspicious(logline, query_name_problem(raw_qname, dotted))
        # The predetector alarms only in wartime; peacetime drops what it would flag.
        triggered = rules.triggered(features) if rules.mode == "predetector" else []
        reasons = name_reasons(raw_qname, domain, dotted)
        if not domain or "empty label" in reasons or triggered:
            dropped.add(logline, raw_qname, domain,
                        reasons + [f for f in triggered if f != "non_dns_character"])
            logger.debug(f"[!] Query name dropped: {_printable(raw_qname)}")
            continue
        
        # Only update progress every 100 lines
        if peace_logcount % 100 == 0:
            logger.info(f"[PEACETIME] Processing line {peace_logcount} ({_printable(domain)})", extra={'progress': True})
        
        peace_logcount += 1
        
        if domain:
            alldomains.add(domain)

        cached = is_cached(logline)
        for detector, drops in zip(detectors, drop_cached):
            detector.process_line(logline, False, withhold=cached and drops)

    dropped.log_summary("Peacetime")
    return peace_logcount, alldomains


def run_wartime(detectors: list, log_generator, tunneling_domains: set, global_allowlist: set,
                expansion_factor: float = 1.0, transfer_event: threading.Event = None,
                payload=None, subdomain_case: str = DEFAULT_SUBDOMAIN_CASE, paxson=None,
                stop_when_all_detected: bool = True, rules: Rules = None, shadow=None,
                drop_cached: list = None) -> tuple:
    """Run one wartime window and evaluate all detectors on it.

    The domain universe used for TN and FPR contains only the registered
    domains seen in this wartime window. Domains seen during peacetime or in
    other DNSExfiltrator configurations are never part of it.

    Args:
        detectors: Detector instances to feed.
        log_generator: Generator yielding parsed log events (or None when idle).
        tunneling_domains: Ground-truth tunneling domains for this window.
        global_allowlist: Global allowlist (reported per detector).
        expansion_factor: Encoding expansion factor of the tunnel traffic in
            this window, used to estimate the real uplink data volume.
        transfer_event: Set when the window's tunnel has finished (the
            exfiltrated file has arrived, the tunnel pcap has been replayed,
            the client has exited; see ``finish_window()``). The window then
            keeps reading until it has caught up with the log as it was at
            that moment (or the log is idle), and ends with the reason given
            to ``finish_window()`` (``transfer_complete`` if the event was set
            directly). ``None`` disables this. The phase timer
            (``wartime_stop_event`` without a stop reason) ends the window the
            same way, with ``timer``: everything the collector logged before
            the window's time was up is evaluated, however far the loop was
            behind. ``all_detected``, ``tunnel_blocked`` and
            ``request_wartime_stop()`` end it at once.
        payload: ``DNSExfilPayload`` of the configuration (DNSExfiltrator mode).
            Tunnel queries are then split into init, data and dilution queries,
            and every result gets ``net_up_bytes``: the file bytes of the unique
            data chunks that passed before the detector's alarm (exact, from the
            chunk length and the encoding). ``estimated_real_traffic_up_bytes``
            is set to the same value. Without it the estimate stays
            ``traffic_volume_up_bytes / expansion_factor``.
        subdomain_case: Case of the subdomain labels as the detectors get
            them (``preserve``, ``lowercase``, ``uppercase`` or ``0x20``),
            emulating where they observe DNS. Every event's ``dns.qname`` is
            rewritten before anything reads it; ground truth and payload
            accounting compare case-insensitively and are not affected.
        paxson: ``PaxsonWindow`` (``detection/paxson_bound.py``) for the
            window's tunnel domains, or ``None``. Every tunnel query that
            reaches the detectors is added with the query name as captured
            (before the case rewrite); dropped lines are dropped for it as
            for the detectors (see ``DroppedNames``). ``counts`` then gets the window's Paxson statistics and every
            result ``paxson_up_bytes`` (bound over the tunnel queries that
            passed before the detector's alarm, summed over the tunnel
            domains), ``paxson_up_bytes_by_domain`` and the window's
            ``exfil_rate_bytes_per_s``.
        rules: ``Rules`` (``rules`` of config.yaml; default: block after 3
            violations, predetector off). Every line first gets its lossless
            query name (``restore_raw_names()``) and passes the protocol filter
            (``detection/protocol_filter.py``): violating lines and lines of
            blocked domains are dropped before anything counts them. Once every
            tunneling domain is blocked the window ends (``tunnel_blocked``,
            also in windows that run until finished). Every remaining line gets
            ``tunframe.suspicious`` (``detection/predetector.py``); with
            ``rules.predetector.mode: predetector`` a line with a feature from
            ``alarm_on`` flags its domain for every detector instead of
            reaching ``detect()``.
        shadow: ``ShadowCache`` (``detection/shadow_cache.py``) or ``None``. It
            marks every query the resolver would have answered from its cache
            (``tunframe.cached``); no line is removed. ``counts`` then gets
            ``cached_queries`` and ``tunnel_cached_queries``.
        drop_cached: Per detector, whether marked lines are withheld from its
            ``detect()`` (``cache_filter_flags()``); they count as passed.
            Results then get ``cached_lines_withheld``.

    Returns:
        tuple: (results, logcount, tunnel_count, seen_tunnels, alldomains, counts).
        ``logcount`` and ``tunnel_count`` count log lines (queries and
        responses). ``alldomains`` is the set of registered domains seen in
        this window. ``counts`` splits lines into ``total_queries``,
        ``total_responses``, ``tunnel_queries`` and ``tunnel_responses``, plus
        the dropped malformed lines (``DroppedNames.as_counts()``),
        the filter's statistics (``ProtocolFilter.as_counts()``), the lines
        per suspicious feature (``SuspiciousCounts.as_counts()``),
        ``stop_when_all_detected``: end the window once every detector has
        flagged every tunneling domain (``all_detected``). ``False`` for
        windows that run until their tunnel has finished.
        ``interrupted`` (True if Ctrl+C ended the window early) and
        ``stop_reason``: ``transfer_complete``, ``all_detected``,
        ``tunnel_blocked``, ``timer``, ``log_ended``, ``interrupted``, or a
        reason passed to ``request_wartime_stop`` (``user_skip``, ``user_stop``).
    """
    rules = rules or Rules()
    alldomains = set()
    tunneling_domains_seen = {domain: False for domain in tunneling_domains}
    
    logcount = 0
    tunnel_count = 0
    # tunnel_up_bytes / tunnel_down_bytes: the whole tunnel payload of the window,
    # the denominator of a detector's ULV% / DLV% (share leaked before its alarm).
    # *_by_channel: the same bytes per data channel (see documentation/detectors.md, Data channels),
    # including the hop-by-hop channels that tunnel_up_bytes / tunnel_down_bytes leave out.
    counts = {"total_queries": 0, "total_responses": 0, "tunnel_queries": 0, "tunnel_responses": 0,
              "tunnel_up_bytes": 0, "tunnel_down_bytes": 0,
              "tunnel_up_bytes_by_channel": {}, "tunnel_down_bytes_by_channel": {}}
    if payload is not None:
        # tunnel_net_up_bytes: file bytes of the unique data chunks in the window.
        counts.update({"tunnel_net_up_bytes": 0, "tunnel_data_queries": 0, "tunnel_init_queries": 0,
                       "tunnel_dilution_queries": 0, "tunnel_retried_queries": 0})
    if shadow is not None:
        counts.update({"cached_queries": 0, "tunnel_cached_queries": 0})
    filtering = bool(drop_cached) and any(drop_cached)
    drop_cached = drop_cached or [False] * len(detectors)
    dropped = DroppedNames(tunneling_domains)
    protocol = ProtocolFilter(rules.block_after, tunneling_domains)
    suspicious = SuspiciousCounts(set(tunneling_domains))
    predetector = rules.mode == "predetector"
    window_chunks = set()
    detector_chunks = [set() for _ in detectors]
    detector_net = [0] * len(detectors)
    
    # The caller clears wartime_stop_event before arming the phase timer;
    # clearing it here would swallow a stop that was already signalled.
    interrupted = False
    stop_reason = None
    # When the timer fires or the tunnel finishes, the window still reads the
    # log up to where it ended at that moment (drain_target): lines the
    # collector wrote before the end but the loop had not reached yet belong
    # to the window. drain_reason becomes the stop reason once caught up.
    drain_target = None
    drain_reason = None
    try:
        while True:
            if stop_reason is not None or _external_stop["reason"] is not None:
                break  # all_detected, tunnel_blocked, user_skip/user_stop: end now
            if drain_reason is None:
                if wartime_stop_event.is_set():
                    drain_reason = "timer"
                elif transfer_event is not None and transfer_event.is_set():
                    drain_reason = _finish["reason"] or "transfer_complete"
                if drain_reason is not None:
                    drain_target = _drain_target(
                        log_generator, "Window time is up" if drain_reason == "timer" else "Transfer complete")
            if drain_reason is not None and _caught_up(log_generator, drain_target):
                stop_reason = drain_reason
                break
            try:
                logline = next(log_generator)
            except StopIteration:
                if getattr(log_generator, "end_offset", None) is None:
                    logger.warning(f"\n⚠ Log ended after {logcount} lines")
                stop_reason = "log_ended"
                break

            # Idle poll: the reader yields None so the stop events are re-checked.
            # Idle after the transfer finished means the log has been caught up.
            if logline is None:
                if drain_reason is not None:
                    stop_reason = drain_reason
                    break
                continue
            restore_raw_names(logline)
            if shadow is not None:
                shadow.annotate(logline)
            raw_qname = get_fqdn(logline)  # lossless, as on the wire, for the Paxson bound
            domain = get_registered_domain(logline)
            # Protocol filter: dropped before anything counts the line (no counter, leak or bound).
            drop = protocol.check(logline, domain)
            if drop:
                dropped.add(logline, raw_qname, domain, [drop])
                if drop == "protocol_violation" and stop_reason is None and protocol.all_tunnels_blocked():
                    logger.info("[+] Every tunneling domain is blocked after protocol violations. Stopping Wartime...")
                    stop_reason = "tunnel_blocked"
                    wartime_stop_event.set()
                continue
            apply_subdomain_case_to_event(logline, subdomain_case)
            if get_fqdn(logline) is None:
                continue

            # Judged on the lossless name (before the case rewrite), see query_name_problem().
            dotted = is_dotted_label(logline)
            problem = query_name_problem(raw_qname, dotted)
            features = annotate_suspicious(logline, problem)
            triggered = rules.triggered(features) if predetector else []
            rule_alarm = bool(domain) and bool(triggered)
            if (not domain or has_empty_label(raw_qname)) and not rule_alarm:
                # Dropped for the detectors, the counts and the Paxson bound.
                dropped.add(logline, raw_qname, domain, name_reasons(raw_qname, domain, dotted))
                logger.debug(f"[!] Query name dropped: {_printable(raw_qname)}")
                continue
            if suspicious.add(features, domain):
                LIVE["sf"] += 1

            alldomains.add(domain)

            # Only update progress every 100 lines
            if logcount % 100 == 0:
                logger.info(f"[WARTIME] Processing line {logcount} ({_printable(domain)})", extra={'progress': True})
        
            istunnel = False
            logcount += 1
            response = is_response(logline)
            counts["total_responses" if response else "total_queries"] += 1
            cached = shadow is not None and is_cached(logline)
            if cached and not response:
                counts["cached_queries"] += 1
                counts["tunnel_cached_queries"] += domain in tunneling_domains
        
            if domain in tunneling_domains:
                tunneling_domains_seen[domain] = True
                istunnel = True
                tunnel_count += 1
                counts["tunnel_responses" if response else "tunnel_queries"] += 1
                direction, channels = line_channels(logline)
                counts[f"tunnel_{direction}_bytes"] += channel_total(direction, channels)
                by_channel = counts[f"tunnel_{direction}_bytes_by_channel"]
                for channel, nbytes in channels.items():
                    by_channel[channel] = by_channel.get(channel, 0) + nbytes
                logger.debug(f"[!] Tunneling seen...({_printable(domain)})")
        
            if rule_alarm:
                # Predetector: a line with a feature from rules.predetector.alarm_on (by default a
                # name with non-DNS characters) counts as detected by every detector. The line is
                # counted above and enters the Paxson bound, but never reaches detect() or the decoder.
                reasons = name_reasons(raw_qname, domain, dotted)
                if reasons:
                    dropped.add(logline, raw_qname, domain, reasons, auto_alarm=True)
                if any([detector.flag_malformed(domain) for detector in detectors]):
                    logger.info(f"[!] {_printable(domain)}: {', '.join(triggered)} "
                                f"({_printable(raw_qname)[:80]}); flagged for all detectors (predetector)")
                if paxson is not None and istunnel:
                    # The alarming line itself never counts as leaked (only allowlisted detectors leak it).
                    paxson.add_event(logline, raw_qname, domain, _leak_mask(detectors, domain))
            else:
                chunk = payload.classify(logline) if payload is not None and istunnel else None
                if chunk is not None:
                    kind, key, size = chunk
                    counts[f"tunnel_{kind}_queries"] += 1
                    if kind == "data":
                        if key in window_chunks:
                            counts["tunnel_retried_queries"] += 1
                        else:
                            window_chunks.add(key)
                            counts["tunnel_net_up_bytes"] += size

                for detector, drops in zip(detectors, drop_cached):
                    detector.process_line(logline, istunnel, withhold=cached and drops)

                if paxson is not None and istunnel:
                    paxson.add_event(logline, raw_qname, domain, _leak_mask(detectors, domain))

                # Exact ULV per detector: data chunks that passed before its alarm
                # (same rule as traffic_volume_up_bytes: the alarming line is not counted).
                if chunk is not None and chunk[0] == "data":
                    for i, detector in enumerate(detectors):
                        if domain not in detector.alarms and chunk[1] not in detector_chunks[i]:
                            detector_chunks[i].add(chunk[1])
                            detector_net[i] += chunk[2]

            done = True

            for detector in detectors:
                if detector.alarms.intersection(tunneling_domains) != tunneling_domains or len(tunneling_domains) == 0:
                    done = False
                    break

            if done and stop_when_all_detected and stop_reason is None:
                logger.info("[+] All tunneling domains detected. Stopping Wartime...")
                stop_reason = "all_detected"
                wartime_stop_event.set()
    
    except KeyboardInterrupt:
        # Ctrl+C: stop reading and evaluate the partial window so its
        # results can still be written (status 'interrupted').
        interrupted = True
        logger.warning("\n[!] Interrupted: evaluating the partial wartime window")
    counts["interrupted"] = interrupted
    external, _external_stop["reason"] = _external_stop["reason"], None
    counts["stop_reason"] = "interrupted" if interrupted else (stop_reason or external or "timer")
    
    seen_tunnels = set([domain for domain, seen in tunneling_domains_seen.items() if seen])
    counts.update(dropped.as_counts())
    counts.update(protocol.as_counts())
    counts.update(suspicious.as_counts())
    dropped.log_summary("Wartime window")
    
    if payload is not None:
        counts["exfil_file_bytes"] = payload.announced_size
        counts["init_encoding"] = payload.announced_encoding

    paxson_per_detector = None
    if paxson is not None:
        paxson_window, paxson_per_detector = paxson.finish(len(detectors))
        counts.update(paxson_window)
        counts["paxson_metadata"] = paxson.metadata()
        net = counts.get("tunnel_net_up_bytes")
        if payload is not None and net:
            active = counts["tunnel_active_seconds"]
            counts["net_rate_bytes_per_s"] = net / active if active > 0 else None
            counts["paxson_net_ratio"] = counts["paxson_bound_bytes"] / net
    # ULV (net_up_bytes) in every tunnel window. Exact: DNSExfiltrator windows decode the file bytes
    # exactly; windows without a decoder (tunnel replays) use the Paxson bound.
    paxson_net = payload is None and paxson_per_detector is not None and counts.get("tunnel_queries", 0) > 0
    if payload is not None:
        counts["tunnel_net_method"] = "decoded"
    elif paxson_net:
        counts["tunnel_net_up_bytes"] = counts["paxson_bound_bytes"]
        counts["net_rate_bytes_per_s"] = counts.get("exfil_rate_bytes_per_s")
        counts["tunnel_net_method"] = "paxson_bound"
    # Net downlink (C2) leak, by the same rule: exact in DNSExfiltrator windows (the answers carry
    # no data), the downlink Paxson bound in tunnel replays (0 without tunnel responses).
    paxson_down = payload is None and paxson_per_detector is not None and (
        paxson_net or counts.get("tunnel_responses", 0) > 0)
    if payload is not None:
        counts["tunnel_net_down_bytes"] = NET_DOWN_BYTES
        counts["tunnel_net_down_method"] = "decoded"
    elif paxson_down:
        counts["tunnel_net_down_bytes"] = counts["paxson_down_bound_bytes"]
        counts["tunnel_net_down_method"] = "paxson_bound"

    results = []
    for i, detector in enumerate(detectors):
        logger.debug(f"\n=== Evaluation of {type(detector).__name__} ===")
        result = detector.evaluate(
            seen_tunnels, alldomains, logcount, counts["tunnel_queries"], global_allowlist,
            tunneling_responses=counts["tunnel_responses"],
            expansion_factor=expansion_factor,
        )
        if payload is not None:
            result["net_up_bytes"] = detector_net[i]
            result["estimated_real_traffic_up_bytes"] = detector_net[i]
            result["net_volume_method"] = "decoded"
        elif paxson_net:
            result["net_up_bytes"] = paxson_per_detector[i]["paxson_up_bytes"]
            result["net_volume_method"] = "paxson_bound"
        else:
            result["net_volume_method"] = "expansion_factor"
        if paxson_per_detector is not None:
            result.update(paxson_per_detector[i])
        if payload is not None:
            result["net_down_bytes"] = NET_DOWN_BYTES
            result["net_down_method"] = "decoded"
        elif paxson_down:
            result["net_down_bytes"] = paxson_per_detector[i]["paxson_down_bytes"]
            result["net_down_method"] = "paxson_bound"
        if filtering:
            result["cached_lines_withheld"] = detector.cached_lines_withheld
        results.append(result)
    
    return results, logcount, tunnel_count, seen_tunnels, alldomains, counts


def _leak_mask(detectors: list, domain: str) -> int:
    """Bit ``i`` set if a line of ``domain`` got past detector ``i`` (allowlisted or not flagged yet).

    Same rule as ``traffic_volume_up_bytes``: the line that raises the alarm
    is not counted, allowlisted tunnel traffic counts as leaked.
    """
    mask = 0
    for i, detector in enumerate(detectors):
        if domain in detector.allowlist or domain not in detector.alarms:
            mask |= 1 << i
    return mask


def cfg_safe_get(cfg: dict, path: list[str], default: any = None) -> any:
    """safe get values from yaml with default values"""
    cur = cfg
    for key in path:
        if not isinstance(cur, dict) or key not in cur:
            return default
        cur = cur[key]
    return cur

def format_duration(seconds: float) -> str:
    """Convert seconds to a human-readable duration.

    The value is rounded to whole seconds. Seconds are omitted once the
    duration reaches an hour.

    Args:
        seconds: Duration in seconds (int or float), or ``None`` for a window
            that runs until its tunnel has finished.

    Returns:
        str: For example ``'1h20m'``, ``'5m30s'``, ``'0s'`` or ``'until finished'``.
    """
    if seconds is None:
        return "until finished"
    seconds = int(round(seconds or 0))
    hours = seconds // 3600
    minutes = (seconds % 3600) // 60
    secs = seconds % 60
    
    parts = []
    if hours > 0:
        parts.append(f"{hours}h")
    if minutes > 0:
        parts.append(f"{minutes}m")
    if secs > 0 and hours == 0:  # Only show seconds if no hours
        parts.append(f"{secs}s")
    
    return "".join(parts) or "0s"

# Phase stop events shared with main.py (set by PhaseTimer or by early stop).
wartime_stop_event = threading.Event()
# Set when the exfiltrated file has arrived at the server (see main.TransferWatcher).
transfer_complete_event = threading.Event()
# Reason for a stop requested from outside the timer (dashboard controls).
_external_stop = {"reason": None}
# Why the window's tunnel finished (set together with transfer_complete_event, see finish_window()).
_finish = {"reason": None}


def finish_window(reason: str) -> None:
    """Signal that the window's tunnel has finished, e.g. ``replay_complete`` or ``client_exited``.

    The first reason wins; ``run_wartime()`` then drains the log and ends the
    window with it.
    """
    if not transfer_complete_event.is_set():
        _finish["reason"] = reason
        transfer_complete_event.set()


def clear_window_finish() -> None:
    """Reset the finish signal before a window starts."""
    _finish["reason"] = None
    transfer_complete_event.clear()


def reset_wartime_stop() -> None:
    """Clear the stop event and any pending external stop reason (new window)."""
    _external_stop["reason"] = None
    wartime_stop_event.clear()


def request_wartime_stop(reason: str) -> None:
    """End the running wartime window now and record ``reason`` as its stop reason."""
    _external_stop["reason"] = reason
    wartime_stop_event.set()
peacetime_stop_event = threading.Event()
peacetime_done = threading.Event()
# Set by request_peacetime_stop(): peacetime ends at once instead of catching up with the log.
_peace_stop = {"reason": None}


def reset_peacetime_stop() -> None:
    """Clear the peacetime stop event and any pending stop request (before the phase)."""
    _peace_stop["reason"] = None
    peacetime_stop_event.clear()


def request_peacetime_stop(reason: str) -> None:
    """End peacetime now, without catching up with the log (e.g. ``user_stop``)."""
    _peace_stop["reason"] = reason
    peacetime_stop_event.set()

def load_detectors(detectors_path, active_detectors=None, skipped=None):
    """Load and instantiate detectors from ``detectors_path``.

    Every subdirectory with a ``detector.py`` is a detector package. Only
    concrete ``Detector`` subclasses defined in that ``detector.py`` are used;
    imported helper classes and other classes are ignored.

    Error policy: a detector listed in ``active_detectors`` that is missing or
    fails to import or instantiate aborts the run. Without an active list,
    a failing detector is logged with its traceback and skipped.

    Missing packages are the exception if ``skipped`` is given: a detector whose
    ``requirements.txt`` is not satisfied, or that imports a module that is not
    installed, is left out and reported there, whether listed or not.

    Args:
        detectors_path: Directory containing one subdirectory per detector.
        active_detectors: Directory names to load, or None for all.
        skipped: Dict that receives ``{directory name: [missing package, ...]}``;
            None treats missing packages like any other load failure.

    Returns:
        list: Detector instances.

    Raises:
        RuntimeError: If an explicitly requested detector cannot be loaded.
    """
    from detection.detector_base.detector_base import Detector

    requested = set(active_detectors) if active_detectors is not None else None
    detectors = []
    failures = []
    found = set()
    for folder in sorted(os.listdir(detectors_path)):
        folder_path = os.path.join(detectors_path, folder)
        if not os.path.isdir(folder_path) or folder.startswith("__"):
            continue
        if requested is not None and folder not in requested:
            logger.info(f"⊘ Skipping {folder} (not in active detectors)")
            continue
        if not os.path.isfile(os.path.join(folder_path, "detector.py")):
            logger.warning(f"⚠ Skipping {folder} (no detector.py)")
            continue
        found.add(folder)
        logger.info(f"✓ Loading: {folder}")
        try:
            missing_packages = missing_requirements(folder_path)
            if missing_packages:
                if skipped is None:
                    raise ImportError(f"missing packages: {', '.join(missing_packages)}")
                skipped[folder] = missing_packages
                continue
            module = importlib.import_module(f"detection.detectors.{folder}.detector")
            classes = [obj for _, obj in inspect.getmembers(module, inspect.isclass)
                       if obj.__module__ == module.__name__ and issubclass(obj, Detector)
                       and not inspect.isabstract(obj)]
            if not classes:
                raise ImportError(f"no concrete Detector subclass in {folder}/detector.py")
            detectors.extend([cls() for cls in classes])
        except Exception as e:
            # A package the detector does not declare (or a local one, which has no version to check).
            # A missing module of TunFrame or of the detector itself is a bug, not a missing package.
            if (skipped is not None and isinstance(e, ModuleNotFoundError)
                    and e.name and e.name.split(".")[0] != "detection"):
                skipped[folder] = [f"module {e.name} (not installed)"]
                continue
            logger.error(f"✗ Failed to load {folder}: {e}", exc_info=True)
            failures.append(folder)

    missing = sorted(requested - found) if requested is not None else []
    if missing:
        raise RuntimeError(f"Requested detectors not found in {detectors_path}: {missing}")
    if requested is not None and failures:
        raise RuntimeError(f"Requested detectors failed to load: {failures}")
    return detectors
