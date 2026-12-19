"""Shadow cache: which queries would the resolver have answered from its cache?

The monitor sits between the stub clients and the resolver, so it sees every
query, also those the resolver never forwards. Replayed pcaps do not pass BIND
at all. ``ShadowCache`` therefore keeps the cache the modelled resolver would
have, from the answers in the log, and marks every query line with
``tunframe.cached`` (``True``/``False``); a response gets the mark of its query.
Nothing is ever removed from the log.

Rules (documentation/network-model.md#shadow-cache):

* every record of an answer section is an entry of its own until
  ``t + min(TTL, max-cache-ttl)`` (the smallest TTL of its RRset), so a CNAME
  chain is as fresh as each of its records;
* NXDOMAIN (whole name) and NODATA (name and type) last
  ``min(SOA minimum, SOA TTL, max-ncache-ttl)`` (RFC 2308); without a SOA they
  are not cached;
* the answer to a cached query changes nothing: the resolver would not have
  asked for it, so it cannot extend an entry.

The limits come from the resolver's own configuration template
(``config.network_model.read_cache_limits()``). Lines are processed in log
order, live or afterwards with the same result.

``LiveValidation`` compares the marks with the queries BIND really forwarded.

Annotate a collector log afterwards::

    python3 -m detection.shadow_cache dnslogs.json [--out annotated.json]
"""
import argparse
import bisect
import json
import re
import struct
import sys
from pathlib import Path

from config.network_model import CacheLimits, read_cache_limits
from detection import wire
from detection.detector_base.feature_extraction import json_safe_get, registered_domain
from detection.paxson_bound import parse_timestamp_ns

RESOLVER_TEMPLATE = Path(__file__).resolve().parent.parent / "config" / "templates" / "resolver.conf"
SECOND = 1_000_000_000
NXDOMAIN, TYPE_ANY, FLAG_TC = 3, 255, 0x0200
MAX_CHAIN = 16          # CNAMEs followed per name
PURGE_EVERY = 100_000   # new entries between two removals of the expired ones


def _lower(labels) -> tuple:
    return tuple(label.lower() for label in labels)   # bytes.lower() is ASCII only, as DNS case is


class ShadowCache:
    """The cache of the modelled resolver. Starts empty.

    ``observer``: called as ``observer(time_ns, labels, qtype, cached)`` for
    every query (``LiveValidation.observe``), or ``None``.
    """

    def __init__(self, limits: CacheLimits):
        self.limits = limits
        self.observer = None
        self.flush()

    def flush(self) -> None:
        """Empty the cache (``rndc flush``)."""
        self._entries = {}     # (name, type or None for NXDOMAIN, class) -> (expiry in ns, CNAME target or None)
        self._open = {}        # (client, port, transaction ID, name, type) -> was the query cached
        self._since_purge = 0

    def flush_domains(self, domains) -> None:
        """Remove every name at or below ``domains`` (``rndc flushtree``)."""
        trees = [tuple(label.encode("latin-1", "replace").lower() for label in d.rstrip(".").split(".")) for d in domains]
        self._entries = {key: entry for key, entry in self._entries.items()
                         if not any(key[0][-len(tree):] == tree for tree in trees)}

    def copy(self) -> "ShadowCache":
        """An independent cache with the same content and no observer."""
        other = ShadowCache(self.limits)
        other._entries, other._open = dict(self._entries), dict(self._open)
        return other

    def __len__(self) -> int:
        return len(self._entries)

    def __bool__(self) -> bool:
        return True   # an empty cache is still a cache

    # -- cache -------------------------------------------------------------

    def _live(self, key, now: int):
        entry = self._entries.get(key)
        return entry if entry is not None and now < entry[0] else None

    def _put(self, key, now: int, ttl: int, target=None) -> None:
        if ttl > 0 and self._live(key, now) is None:
            self._entries[key] = (now + ttl * SECOND, target)
            self._since_purge += 1
            if self._since_purge >= PURGE_EVERY:
                self._entries = {k: e for k, e in self._entries.items() if now < e[0]}
                self._since_purge = 0

    def lookup(self, name: tuple, qtype: int, qclass: int, now: int) -> bool:
        """Could the cache answer this question completely at ``now``?"""
        if qtype == TYPE_ANY:
            return False
        for _ in range(MAX_CHAIN):
            if self._live((name, qtype, qclass), now) or self._live((name, None, qclass), now):
                return True
            alias = self._live((name, wire.TYPE_CNAME, qclass), now)
            if alias is None or alias[1] is None:
                return False
            name = alias[1]
        return False

    def store(self, payload: bytes, msg: wire.WireMessage, now: int) -> None:
        """Take the records of a response the resolver had to fetch."""
        if msg.rcode not in (0, NXDOMAIN) or msg.flags & FLAG_TC:
            return
        question, records = msg.questions[0], {}
        for rr in msg.answer:
            key = (_lower(rr.owner), rr.rtype, rr.rclass)
            ttl = rr.ttl if rr.ttl < 1 << 31 else 0      # RFC 2181: a TTL with the top bit set is 0
            target = None
            if rr.rtype == wire.TYPE_CNAME:
                try:
                    target = _lower(wire.read_name(payload, rr.rdata_offset)[0])
                except wire.WireError:
                    continue
            records[key] = (min(ttl, records[key][0]) if key in records else ttl, target)
        for key, (ttl, target) in records.items():
            self._put(key, now, min(ttl, self.limits.max_ttl), target)

        if question.qtype == TYPE_ANY:
            return
        name = _lower(question.labels)     # the end of the CNAME chain is what does not exist
        for _ in range(MAX_CHAIN):
            if (name, question.qtype, question.qclass) in records:
                return
            alias = records.get((name, wire.TYPE_CNAME, question.qclass))
            if alias is None:
                break
            name = alias[1]
        soa = next((rr for rr in msg.authority if rr.rtype == wire.TYPE_SOA and rr.rdlength >= 20), None)
        if soa is None:
            return
        minimum = struct.unpack("!I", soa.rdata[-4:])[0]
        self._put((name, None if msg.rcode == NXDOMAIN else question.qtype, question.qclass), now,
                  min(minimum, soa.ttl, self.limits.max_ncache_ttl))

    # -- log lines ---------------------------------------------------------

    def annotate(self, event: dict):
        """Mark one collector line with ``tunframe.cached`` and update the cache.

        Lines must come in log order. A query that cannot be read is not
        cached; a response whose query was not seen gets no mark.

        Returns:
            The mark (``True``, ``False``) or ``None``.
        """
        payload = wire.payload_of(event)
        msg = wire.parse(payload) if payload is not None else None
        usable = msg is not None and msg.error is None and len(msg.questions) == 1
        response = msg.qr if msg is not None else json_safe_get(event, "dns.flags.qr") is True
        if not usable:
            if response:
                return None
            event.setdefault("tunframe", {})["cached"] = False
            return False
        now = parse_timestamp_ns(json_safe_get(event, "dnstap.timestamp-rfc3339ns", ""))
        question = msg.questions[0]
        labels = _lower(question.labels)
        key = (json_safe_get(event, "network.query-ip"), json_safe_get(event, "network.query-port"), msg.id, labels,
               question.qtype)
        if response:
            cached = self._open.pop(key, None)
            if not cached:
                self.store(payload, msg, now)
            if cached is None:
                return None
        else:
            cached = self._open[key] = self.lookup(labels, question.qtype, question.qclass, now)
            if self.observer is not None:
                self.observer(now, labels, question.qtype, cached)
        event.setdefault("tunframe", {})["cached"] = cached
        return cached


def is_cached(event: dict) -> bool:
    """True if the line is marked as answered from the cache."""
    return json_safe_get(event, "tunframe.cached") is True


# --------------------------------------------------------------------------- validation against BIND

# "2026-12-18T17:03:53.716Z client @0x7f.. 10.1.1.1#4711 (a.tunnel.com): query: a.tunnel.com IN A +E(0)K (10.5.5.5)"
_QUERY_LINE = re.compile(r"^(\S+) .*?: query: (\S+) (\S+) (\S+)")
_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "NULL": 10, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33,
          "NAPTR": 35, "DNAME": 39, "DS": 43, "DNSKEY": 48, "SVCB": 64, "HTTPS": 65, "SPF": 99, "ANY": TYPE_ANY}


def presentation_labels(text: str) -> tuple:
    r"""Lowercased labels of a name as BIND logs it (``\.`` and ``\DDD`` are one byte of a label)."""
    labels, label, i = [], bytearray(), 0
    raw = text.encode("latin-1", "replace")
    while i < len(raw):
        if raw[i] == 0x5C and raw[i + 1:i + 4].isdigit() and len(raw[i + 1:i + 4]) == 3:
            label.append(int(raw[i + 1:i + 4]) & 0xFF)
            i += 4
        elif raw[i] == 0x5C and i + 1 < len(raw):
            label.append(raw[i + 1])
            i += 2
        elif raw[i] == 0x2E:
            labels.append(bytes(label))
            label = bytearray()
            i += 1
        else:
            label.append(raw[i])
            i += 1
    if label:
        labels.append(bytes(label))
    return _lower(labels)


def forwarded_queries(log_path, start_offset: int = 0) -> list:
    """``[(time_ns, labels, qtype)]`` from the simulated root server's query log (an unknown type is ``None``)."""
    try:
        with open(log_path, "rb") as f:
            f.seek(start_offset)
            data = f.read().decode("latin-1")
    except OSError:
        return []
    found = []
    for line in data.splitlines():
        match = _QUERY_LINE.match(line)
        if not match:
            continue
        stamp, name, _, qtype = match.groups()
        try:
            when = parse_timestamp_ns(stamp)
        except ValueError:
            continue
        number = _TYPES.get(qtype) or (int(qtype[4:]) if re.fullmatch(r"TYPE\d+", qtype) else None)
        found.append((when, presentation_labels(name), number))
    return found


class LiveValidation:
    """Compares the marks of one window with the queries the resolver forwarded.

    Only live queries pass BIND, and only those for ``domains`` (the
    DNSExfiltrator domains) go to the simulated root server, which logs them.
    Replayed queries cannot be validated.

    A forwarded query is assigned to the last client query for the same name
    and type before it. "Cached" is the positive class: precision is the share
    of marked queries that were indeed not forwarded, recall the share of the
    queries that were not forwarded that is marked.
    """
    TOLERANCE_NS = 1_000_000   # BIND cuts its timestamps off at the millisecond

    def __init__(self, domains, log_path, start_offset: int):
        self.domains, self.log_path, self.start_offset = set(domains), log_path, start_offset
        self._queries = {}   # (labels, qtype) -> [[time_ns, cached, forwarded], ...] in log order

    def observe(self, now: int, labels: tuple, qtype: int, cached: bool) -> None:
        if registered_domain(wire.name_text(labels)) in self.domains:
            self._queries.setdefault((labels, qtype), []).append([now, cached, False])

    def finish(self) -> dict:
        """The confusion matrix of the window; ``available`` is ``False`` if BIND logged nothing."""
        forwards = forwarded_queries(self.log_path, self.start_offset)
        unmatched = 0
        for rows in self._queries.values():
            rows.sort(key=lambda row: row[0])
        for when, labels, qtype in forwards:
            rows = self._queries.get((labels, qtype), [])
            index = bisect.bisect_right([row[0] for row in rows], when + self.TOLERANCE_NS)
            if index:
                rows[index - 1][2] = True
            else:
                unmatched += 1
        rows = [row for rows in self._queries.values() for row in rows]
        tp = sum(cached and not forwarded for _, cached, forwarded in rows)
        fp = sum(cached and forwarded for _, cached, forwarded in rows)
        fn = sum(not cached and not forwarded for _, cached, forwarded in rows)
        tn = len(rows) - tp - fp - fn
        return {"available": bool(forwards), "queries": len(rows), "forwarded_log_lines": len(forwards),
                "unmatched_log_lines": unmatched,
                "cached_not_forwarded": tp, "cached_but_forwarded": fp,
                "not_cached_not_forwarded": fn, "not_cached_forwarded": tn,
                "precision": tp / (tp + fp) if tp + fp else None, "recall": tp / (tp + fn) if tp + fn else None,
                "agreement": (tp + tn) / len(rows) if rows else None}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Mark every query of a collector log that the resolver would have "
                                                 "answered from its cache (tunframe.cached).")
    parser.add_argument("log", type=Path)
    parser.add_argument("--out", type=Path, help="write the annotated log here")
    args = parser.parse_args(argv)
    if args.out and args.out.exists() and args.out.samefile(args.log):
        parser.error("--out must not be the log itself")
    cache, marks = ShadowCache(read_cache_limits(RESOLVER_TEMPLATE)), {True: 0, False: 0}
    out = open(args.out, "w", encoding="utf-8") if args.out else None
    try:
        with open(args.log, "rb") as log:
            for line in log:
                try:
                    event = json.loads(line.strip(b"\x00 \t\r\n"))
                except ValueError:
                    continue
                mark = cache.annotate(event)
                if json_safe_get(event, "dns.flags.qr") is not True and mark is not None:
                    marks[mark] += 1
                if out:
                    out.write(json.dumps(event, separators=(",", ":")) + "\n")
    finally:
        if out:
            out.close()
    total = sum(marks.values())
    print(f"{marks[True]} of {total} queries cached ({marks[True] / total:.1%})" if total else "no queries")
    return 0


if __name__ == "__main__":
    sys.exit(main())
