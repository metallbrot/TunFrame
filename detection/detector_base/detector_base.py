"""Base class of every detector: line filtering, timing, leakage accounting and metrics.

See documentation/detectors.md for how to write a detector and for every metric.
"""
import time
import logging
from abc import ABC, abstractmethod
from detection.detector_base.metrics import true_positive_rate, false_positive_rate
from detection.detector_base.feature_extraction import (
    get_registered_domain, is_response, format_bytes, query_payload_bytes, response_payload_bytes, line_channels, printable,
)


# Get the logger configured in main.py
logger = logging.getLogger('dns_detector')

def _add_channels(totals: dict, logline: dict) -> None:
    """Add the line's bytes per data channel to ``totals`` (``{"up": {...}, "down": {...}}``)."""
    direction, channels = line_channels(logline)
    side = totals[direction]
    for channel, nbytes in channels.items():
        side[channel] = side.get(channel, 0) + nbytes


class Detector(ABC):
    """Base class for detectors evaluated by TunFrame.

    Subclasses implement ``detect()`` and add registered domains to
    ``self.alarms``. ``process_line()`` calls ``detect()`` only for domains that
    are neither allowlisted nor already flagged in the current phase.

    ``reset()`` runs a detector's ``__init__`` again before every window, so
    all internal state (windows, trackers, sketches) must live on the instance
    and be set up there. Mutable module or class variables are not reset.

    ``drops_cached_queries``: set to ``True`` in a detector whose method drops
    queries answered from the resolver's cache (Paxson et al., §6.1). With
    ``detectors.cache_filter: per_detector`` only those detectors do.
    """
    drops_cached_queries = False

    def __new__(cls, *args, **kwargs):
        # Remembered for reset(), which calls __init__ again with the same arguments.
        self = super().__new__(cls)
        self._init_args = (args, kwargs)
        return self

    def __init__(self):
        self.allowlist = set()
        self.clear_window()

    @abstractmethod
    def detect(self, logline: dict):
        pass

    def reset(self) -> None:
        """Make the detector equal to a newly created one, except for its allowlist.

        ``main.py`` calls this before every window, so no window depends on
        the traffic of peacetime or of an earlier window. Everything on the
        instance is dropped and ``__init__`` runs again (models are reloaded).
        """
        allowlist, init_args = self.allowlist, self._init_args
        self.__dict__.clear()
        self._init_args = init_args
        args, kwargs = init_args
        self.__init__(*args, **kwargs)
        self.allowlist = allowlist

    def clear_window(self) -> None:
        """Clear alarms, counters, runtime and leakage; keep allowlist and internal state."""
        self.start_time = None
        self.first_alarm_time = None
        self.total_process_time = 0.0
        self.processed_lines = 0
        self.detect_calls = 0
        self.alarmed_lines_skipped = 0
        self.cached_lines_withheld = 0
        self.tunneling_missed = 0
        self.tunneling_missed_responses = 0
        self.lv_up = 0
        self.lv_down = 0
        self.lv_channels = {"up": {}, "down": {}}            # leaked bytes per data channel
        self.allowlisted_lv_channels = {"up": {}, "down": {}}
        self.allowlisted_tunnel_lines = 0
        self.allowlisted_tunnel_queries = 0
        self.allowlisted_tunnel_responses = 0
        self.allowlisted_tunnel_lv_up = 0
        self.allowlisted_tunnel_lv_down = 0
        self.alarms = set()
        # Domains flagged by the predetector (rules.predetector.mode: predetector), not by detect().
        self.rule_alarms = set()

    def process_line(self, logline: dict, istunnel: bool, withhold: bool = False):
        """Count one line and give it to ``detect()`` unless its domain is allowlisted or already flagged.

        ``withhold``: the cache filter drops the line for this detector. It
        does not reach ``detect()`` but counts as passed like any other line,
        so leak volumes stay comparable between detectors.
        """
        if self.start_time is None:
            self.start_time = time.time()

        domain = get_registered_domain(logline)

        alarm_count_pre = len(self.alarms)

        if domain in self.allowlist:
            if istunnel:
                # Allowlisted tunneling traffic never reaches detect() and can never
                # raise an alarm. Account for it separately so the run stays fully
                # accounted; the detection decision itself is unchanged.
                self.allowlisted_tunnel_lines += 1
                if is_response(logline):
                    self.allowlisted_tunnel_responses += 1
                    self.allowlisted_tunnel_lv_down += response_payload_bytes(logline)
                else:
                    self.allowlisted_tunnel_queries += 1
                    self.allowlisted_tunnel_lv_up += query_payload_bytes(logline)
                _add_channels(self.allowlisted_lv_channels, logline)
        elif domain in self.alarms:
            # Already flagged in this phase (alarms are cleared at every window
            # start): the decision for this domain is final, so its further lines
            # skip detect() and add neither runtime nor detector state.
            self.alarmed_lines_skipped += 1
        else:
            timediff = 0.0
            if withhold:
                self.cached_lines_withheld += 1
            else:
                start = time.time()
                self.detect(logline)
                timediff = time.time() - start
                self.detect_calls += 1
            
            if istunnel and domain not in self.alarms:
                if is_response(logline):
                    self.tunneling_missed_responses += 1
                    # Downlink leakage: RDATA volume of the response's records.
                    self.lv_down += response_payload_bytes(logline)
                else:
                    self.tunneling_missed += 1
                    # Uplink leakage: full encoded payload of the query name.
                    self.lv_up += query_payload_bytes(logline)
                _add_channels(self.lv_channels, logline)
            self.total_process_time += timediff

        self.processed_lines += 1

        if len(self.alarms) > alarm_count_pre:
            color = "\033[92m" if istunnel else "\033[91m"
            logger.info(f"\n{self.__class__.__name__}: Added {color}{printable(domain)}\033[0m to alarms")

    def flag_malformed(self, domain: str) -> bool:
        """Alarm on ``domain`` because the predetector flagged one of its lines.

        ``rules.predetector.mode: predetector`` in the wartime loop
        (``run_wartime``): a line with a feature from ``alarm_on`` (by default
        a query name with non-DNS characters) never reaches ``detect()``, but
        every detector counts as having flagged its registered domain.
        Allowlisted domains never alarm.

        Returns:
            bool: True if the domain was newly flagged.
        """
        if not domain or domain in self.allowlist or domain in self.alarms:
            return False
        self.alarms.add(domain)
        self.rule_alarms.add(domain)
        return True

    def evaluate(self, tunneling_domains: set, all_domains: set, total_loglines: int, tunneling_queries: int,
                 global_allowlist: set, tunneling_responses: int = 0, expansion_factor: float = 1.0) -> dict:
        """Compute domain-level detection metrics for the finished phase.

        Every registered domain in ``all_domains`` falls into exactly one of the
        four confusion-matrix classes:

        * TP: alarmed tunneling domains.
        * FP: alarmed domains that are not tunneling domains.
        * FN: tunneling domains without an alarm.
        * TN: all remaining domains, i.e. ``all_domains - TP - FP - FN``.

        Args:
            tunneling_domains: Tunneling domains actually seen in this phase.
            all_domains: Registered domains seen in this phase.
            total_loglines: Number of log lines (queries and responses)
                processed in this phase.
            tunneling_queries: Number of tunneling query lines in this phase.
            global_allowlist: Global allowlist, used to report the
                detector-specific part of the allowlist.
            tunneling_responses: Number of tunneling response lines.
            expansion_factor: Encoding expansion factor of the tunnel traffic;
                ``estimated_real_traffic_up_bytes = lv_up / expansion_factor``.

        Returns:
            dict: Metrics, confusion-matrix counts and accounting counters.
        """
        expansion_factor = float(expansion_factor) if expansion_factor else 1.0

        alarms = self.alarms.difference(self.allowlist)
        logger.debug(f"num alarms: {len(alarms)}")
        
        tunneling_loglines = tunneling_queries + tunneling_responses
        if tunneling_loglines == 0:
            tunneling_domains = set()
        
        tp = alarms.intersection(tunneling_domains)
        fp = alarms.difference(tunneling_domains)
        fn = tunneling_domains.difference(tp)
        tn = all_domains.difference(tp).difference(fp).difference(fn)
        
        tpr = true_positive_rate(len(tp), len(fn))
        fpr = false_positive_rate(len(fp), len(tn))
        
        runtime = self.total_process_time
        # Average over the lines that actually reached detect(); allowlisted
        # lines are skipped before detect() and must not dilute the average.
        avg_process_time = self.total_process_time / self.detect_calls if self.detect_calls > 0 else 0.0
        
        logger.debug("\n--- Performance Metrics ---")
        logger.debug(f"Total runtime: {runtime:.3f}s")
        logger.debug(f"Avg processing time per logline: {avg_process_time*1000:.3f} ms")
        logger.debug(f"Processed loglines: {self.processed_lines}/{total_loglines} (reached detect(): {self.detect_calls})")
        
        logger.debug("\n--- Detection Metrics ---")
        logger.debug(f"Total tunnel queries seen: {tunneling_queries} (responses: {tunneling_responses})")
        logger.debug(f"Tunnel queries missed: {self.tunneling_missed} (responses: {self.tunneling_missed_responses})")
        logger.debug(f"Traffic volume down: {format_bytes(self.lv_down)}, Traffic volume up: {format_bytes(self.lv_up)}")
        if self.allowlisted_tunnel_lines:
            logger.debug(f"Allowlisted tunnel traffic (never inspected): {self.allowlisted_tunnel_queries} queries, "
                        f"{self.allowlisted_tunnel_responses} responses, up {format_bytes(self.allowlisted_tunnel_lv_up)}, "
                        f"down {format_bytes(self.allowlisted_tunnel_lv_down)}")
        logger.debug(f"Estimated real traffic volume up: {format_bytes(self.lv_up / expansion_factor)}")
        
        if alarms:
            logger.debug(f"Alarms: {alarms}")
        else:
            logger.debug("Alarms: None")
        
        logger.debug(f"Number of unique registered domains: {len(all_domains)}")
        logger.debug(f"Length Allowlist: {len(self.allowlist)}")
        logger.debug(f"Total alarms: {len(alarms)}, TP: {len(tp)} FP: {len(fp)}, TN: {len(tn)}, FN: {len(fn)}")
        
        accuracy = (len(tp) + len(tn)) / (len(tp) + len(fp) + len(tn) + len(fn)) if (len(tp) + len(fp) + len(tn) + len(fn)) > 0 else 0
        precision = len(tp) / (len(tp) + len(fp)) if (len(tp) + len(fp)) > 0 else 0
        recall = tpr
        f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0
        
        logger.debug(f"Accuracy: {accuracy:.4f}, Precision: {precision:.4f}, Recall: {recall:.4f}, F1: {f1:.4f}")
        logger.debug(f"TPR: {tpr:.4f}, FPR: {fpr:.6f}")
        logger.debug("")
        
        return {
            # Meta information
            "detector_name": self.__class__.__name__,
            
            # Classification metrics
            "accuracy": accuracy,
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "tpr": tpr,
            "fpr": fpr,
            
            # Confusion matrix values
            "tp": len(tp),
            "fp": len(fp),
            "tn": len(tn),
            "fn": len(fn),
            
            # Detailed alarm information
            "alarms_raised": list(alarms),
            "true_positives_list": list(tp),
            "false_positives_list": list(fp),
            "false_negatives_list": list(fn),
            "tunneling_domains": list(tunneling_domains),
            "unique_allowlist": list(self.allowlist - global_allowlist),
            # Alarms raised by the predetector instead of detect() (part of alarms_raised).
            "rule_alarms": sorted(self.rule_alarms - self.allowlist),
            "rule_alarm_count": len(self.rule_alarms - self.allowlist),
            # Performance metrics
            "runtime": runtime,
            "avg_process_time_ms": avg_process_time * 1000,
            "processed_lines": self.processed_lines,
            "detect_calls": self.detect_calls,
            "alarmed_lines_skipped": self.alarmed_lines_skipped,
            "total_loglines": total_loglines,
            
            # Tunneling-specific metrics
            "tunneling_loglines": tunneling_loglines,
            "tunneling_queries": tunneling_queries,
            "tunneling_responses": tunneling_responses,
            "tunneling_missed": self.tunneling_missed,
            "tunneling_missed_responses": self.tunneling_missed_responses,
            "traffic_volume_up_bytes": self.lv_up,
            "traffic_volume_down_bytes": self.lv_down,
            "allowlisted_tunnel_lines": self.allowlisted_tunnel_lines,
            "allowlisted_tunnel_queries": self.allowlisted_tunnel_queries,
            "allowlisted_tunnel_responses": self.allowlisted_tunnel_responses,
            "allowlisted_tunnel_up_bytes": self.allowlisted_tunnel_lv_up,
            "allowlisted_tunnel_down_bytes": self.allowlisted_tunnel_lv_down,
            "traffic_volume_up_bytes_by_channel": dict(self.lv_channels["up"]),
            "traffic_volume_down_bytes_by_channel": dict(self.lv_channels["down"]),
            "allowlisted_tunnel_up_bytes_by_channel": dict(self.allowlisted_lv_channels["up"]),
            "allowlisted_tunnel_down_bytes_by_channel": dict(self.allowlisted_lv_channels["down"]),
            "estimated_real_traffic_up_bytes": self.lv_up / expansion_factor,
            "expansion_factor": expansion_factor,
            
            # Domain statistics
            "total_alarms": len(alarms),
            "total_unique_domains": len(all_domains),
            "allowlist_size": len(self.allowlist),
            "tunneling_domains_count": len(tunneling_domains)
        }
