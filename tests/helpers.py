"""Synthetic collector events and minimal detectors shared by the tests."""
import base64
import json

import dns.flags
import dns.message
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from detection import evaluate as ev
from detection.detector_base.detector_base import Detector
from detection.detector_base.feature_extraction import get_registered_domain

TUNNEL = {'tunnel.com'}


def _labels(qname):
    """Wire labels of a test name: bytes as given, text as Latin-1 (one byte per character, UTF-8
    above U+00FF), so restore_raw_names() gives the same string back. An empty piece ("a..b")
    cannot be a wire label: it becomes a label ending in the byte 0x2E, which reads back the same."""
    raw = qname if isinstance(qname, bytes) else (
        qname.encode("latin-1") if all(ord(c) < 256 for c in qname) else qname.encode("utf-8"))
    labels = []
    for piece in raw.rstrip(b".").split(b".") if raw.strip(b".") else []:
        if piece or not labels:
            labels.append(piece)
        else:
            labels[-1] += b"."
    return labels


def wire_message(qname, qr=False, qtype='A', answers=(), msg_id=0x1234):
    """The DNS message of a test line (answers: collector-style dicts with rdatatype and rdata)."""
    labels = _labels(qname)
    name = dns.name.Name(labels + [b""])
    msg = dns.message.Message(id=msg_id)
    msg.flags = dns.flags.RD | (dns.flags.QR | dns.flags.RA if qr else 0)
    rdtype = dns.rdatatype.from_text(qtype)
    msg.question.append(dns.rrset.RRset(name, dns.rdataclass.IN, rdtype))
    for rr in answers:
        rtype = dns.rdatatype.from_text(rr["rdatatype"])
        rrset = dns.rrset.RRset(name, dns.rdataclass.IN, rtype)
        rrset.add(dns.rdata.from_text(dns.rdataclass.IN, rtype, str(rr["rdata"])), rr.get("ttl", 0))
        msg.answer.append(rrset)
    return msg.to_wire()


def evt(qname, qr=False, qtype='A', ts='2026-11-24T10:00:00.000000000Z', answers=()):
    """A query (or, with ``qr``, response) line as the DNS collector writes it, with the raw message.

    ``qname`` is text (one byte per character, see ``_labels``) or the name's bytes.
    """
    data = wire_message(qname, qr, qtype, answers)
    text = qname.decode("utf-8", "replace") if isinstance(qname, bytes) else qname
    return {"dns": {"qname": text, "qtype": qtype, "flags": {"qr": qr}, "qdcount": 1, "ancount": len(answers),
                    "length": len(data), "qclass": "IN",
                    "resource-records": {"an": [dict(rr, name=text) for rr in answers], "ns": [], "ar": []}},
            "network": {"query-ip": "172.16.40.40"}, "dnstap": {"timestamp-rfc3339ns": ts},
            "extracted": {"dns_payload": base64.b64encode(data).decode()}}


def resp(qname, answers):
    """A response line carrying ``answers`` (collector-style dicts) as its answer records."""
    return evt(qname, qr=True, answers=answers)


def gen(events):
    """Feed ``events`` like a log reader that never runs dry before the end."""
    yield from events


def write_log(path, events):
    """Write ``events`` as a collector log (one JSON object per line) and return ``path``."""
    path.write_text("".join(json.dumps(e) + "\n" for e in events))
    return path


def wartime(detectors, lines, tunnel=TUNNEL, allowlist=(), **kwargs):
    """Run one wartime window over ``lines`` with a fresh stop event."""
    ev.wartime_stop_event.clear()
    return ev.run_wartime(detectors, lines, set(tunnel), set(allowlist), **kwargs)


class Never(Detector):
    """Never raises an alarm."""

    def detect(self, logline):
        pass


class FlagTunnel(Detector):
    """Raises an alarm on tunnel.com at its first query."""

    def detect(self, logline):
        if get_registered_domain(logline) == 'tunnel.com':
            self.alarms.add('tunnel.com')


class Recorder(Detector):
    """Never alarms; records every query name that reaches detect()."""

    def __init__(self):
        super().__init__()
        self.seen = []

    def detect(self, logline):
        self.seen.append(logline['dns']['qname'])
