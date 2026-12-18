"""Exact DNS fields from the collector's raw payload (detection/wire.py) and their use."""
import base64
import struct
import unittest

import dns.edns
import dns.message
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from detection import wire
from detection.detector_base.feature_extraction import (
    answer_payload_bytes, channel_bytes, get_registered_domain, is_dotted_label, normalize_name,
    query_name_problem, query_payload_bytes, registered_domain, restore_raw_names, subdomain_labels,
)
from detection.paxson_bound import query_from_event
from detection.protocol_filter import protocol_violation


def query(name, rdtype="A", **kwargs):
    return dns.message.make_query(name, rdtype, **kwargs)


def response(q, *rrsets, section="answer"):
    r = dns.message.make_response(q)
    getattr(r, section).extend(rrsets)
    return r


def rrset(name, rdtype, *texts, ttl=60):
    return dns.rrset.from_text(dns.name.from_text(name), ttl, "IN", rdtype, *texts)


def generic(name, rdtype, data: bytes, ttl=0):
    """An RRset of any type with raw RDATA (RFC 3597 generic form)."""
    rd = dns.rdata.from_text("IN", rdtype, f"\\# {len(data)} {data.hex()}" if data else "\\# 0")
    rs = dns.rrset.RRset(dns.name.from_text(name), dns.rdataclass.IN, dns.rdatatype.from_text(rdtype))
    rs.add(rd, ttl)
    return rs


def event(msg_or_wire, qname="", qtype="A", qr=None):
    """A collector event carrying the raw message as ``extracted.dns_payload``."""
    data = msg_or_wire if isinstance(msg_or_wire, bytes) else msg_or_wire.to_wire()
    if qr is None:
        qr = bool(struct.unpack_from("!H", data, 2)[0] >> 15)
    return {"dns": {"qname": qname, "qtype": qtype, "flags": {"qr": qr}},
            "network": {"query-ip": "172.16.40.40"},
            "dnstap": {"timestamp-rfc3339ns": "2026-12-14T10:00:00.000000000Z"},
            "extracted": {"dns_payload": base64.b64encode(data).decode()}}


def raw_query(labels, qtype=1, qdcount=1, extra=b""):
    """A query built byte by byte (labels may contain any byte, also 0x2E)."""
    name = b"".join(bytes([len(label)]) + label for label in labels) + b"\x00"
    return struct.pack("!HHHHHH", 0x1234, 0x0100, qdcount, 0, 0, 0) + (name + struct.pack("!HH", qtype, 1)) * qdcount + extra


class ParseTest(unittest.TestCase):
    def test_query_with_edns_options(self):
        opts = [dns.edns.GenericOption(10, b"\x01" * 8), dns.edns.GenericOption(12, b"\x00" * 20),
                dns.edns.GenericOption(65001, b"secret")]
        q = query("a.tunnel.com", "TXT", use_edns=0, payload=1232, want_dnssec=True, options=opts)
        m = wire.parse(q.to_wire())
        self.assertIsNone(m.error)
        self.assertFalse(m.qr)
        self.assertEqual(m.question.labels, (b"a", b"tunnel", b"com"))
        self.assertEqual((m.question.qtype, m.question.qclass), (16, 1))
        self.assertEqual((m.opt.udp_size, m.opt.do, m.opt.version), (1232, True, 0))
        self.assertEqual(m.opt.options, [(10, b"\x01" * 8), (12, b"\x00" * 20), (65001, b"secret")])
        self.assertEqual(m.opt.rdlength, 3 * 4 + 8 + 20 + 6)
        self.assertEqual(m.additional, [])   # the OPT record is not an ordinary record

    def test_null_txt_unknown_and_compressed_answers(self):
        q = query("x.tunnel.com", "NULL")
        r = response(q, generic("x.tunnel.com", "NULL", bytes(range(200))),
                     rrset("x.tunnel.com", "TXT", '"hello" "world"'),
                     generic("x.tunnel.com", "TYPE65399", b"\xff" * 7),
                     rrset("x.tunnel.com", "CNAME", "y.tunnel.com."))
        m = wire.parse(r.to_wire())
        self.assertIsNone(m.error)
        self.assertEqual([rr.rtype for rr in m.answer], [10, 16, 65399, 5])
        self.assertEqual(m.answer[0].rdata, bytes(range(200)))
        self.assertEqual(m.answer[1].rdlength, 12)          # two strings with their length octets
        self.assertEqual(m.answer[2].rdlength, 7)
        self.assertLess(m.answer[3].rdlength, len("y.tunnel.com") + 2)   # compressed as sent
        self.assertTrue(all(rr.owner == (b"x", b"tunnel", b"com") for rr in m.answer))

    def test_svcb_with_params_and_authority(self):
        q = query("tunnel.com", "HTTPS")
        r = response(q, rrset("tunnel.com", "HTTPS", '1 . alpn="h2,h3" ipv4hint=1.2.3.4'))
        r.authority.append(rrset("tunnel.com", "SOA", "ns.tunnel.com. h.tunnel.com. 1 2 3 4 5"))
        m = wire.parse(r.to_wire())
        self.assertEqual([rr.rtype for rr in m.answer], [65])
        self.assertEqual([rr.rtype for rr in m.authority], [6])
        self.assertEqual(m.answer[0].rdata, r.answer[0][0].to_wire())

    def test_extended_rcode(self):
        q = query("tunnel.com", use_edns=0)
        r = dns.message.make_response(q)
        r.set_rcode(23)   # BADCOOKIE: needs the EDNS upper bits
        self.assertEqual(wire.parse(r.to_wire()).rcode, 23)

    def test_truncated_message_keeps_what_was_read(self):
        r = response(query("x.tunnel.com"), rrset("x.tunnel.com", "A", "1.2.3.4", "5.6.7.8")).to_wire()
        m = wire.parse(r[:-3])
        self.assertIn("past the end", m.error)
        self.assertEqual(len(m.answer), 1)
        self.assertIsNone(wire.parse(r[:11]))

    def test_bad_names(self):
        forward = struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + b"\xc0\x20" + b"\x00\x01\x00\x01"
        self.assertIn("prior data", wire.parse(forward).error)
        reserved = struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + b"\x41a\x00\x00\x01\x00\x01"
        self.assertIn("reserved label type", wire.parse(reserved).error)
        long_name = raw_query([b"a" * 63] * 4)   # 4 * 64 + 1 = 257 bytes
        self.assertIn("255", wire.parse(long_name).error)

    def test_label_with_dot_and_several_questions(self):
        m = wire.parse(raw_query([b"a.b", b"tunnel", b"com"], qtype=65399, qdcount=2))
        self.assertEqual(len(m.questions), 2)
        self.assertEqual(m.question.labels, (b"a.b", b"tunnel", b"com"))
        self.assertEqual(m.question.qtype, 65399)

    def test_channel_bytes(self):
        q = query("ab.tunnel.com", use_edns=0, options=[dns.edns.GenericOption(12, b"\x00" * 10)])
        self.assertEqual(wire.channel_bytes(wire.parse(q.to_wire()), 2), {"name": 2, "edns": 14, "records": 0})
        r = response(query("ab.tunnel.com"), generic("ab.tunnel.com", "NULL", b"\x01" * 50))
        r.additional.append(rrset("ns.tunnel.com", "A", "1.2.3.4"))
        self.assertEqual(wire.channel_bytes(wire.parse(r.to_wire()), 0),
                         {"answer": 50, "authority": 0, "additional": 4, "edns": 0})


class EventTest(unittest.TestCase):
    def test_restore_from_payload(self):
        e = restore_raw_names(event(query("aBc.De.tunnel.com", "TYPE65399"), qname="garbled", qtype="UNKNOWN"))
        self.assertEqual(e["dns"]["qname"], "aBc.De.tunnel.com")
        self.assertEqual(e["tunframe"]["qtype_num"], 65399)
        self.assertEqual(query_payload_bytes(e), 5)
        self.assertEqual(channel_bytes(e, "up"), {"name": 5, "edns": 0, "records": 0})
        self.assertEqual(query_from_event(e).qtype, 65399)   # no "UNKNOWN" error

    def test_answer_bytes_are_rdlength(self):
        q = query("x.tunnel.com", "NULL")
        e = restore_raw_names(event(response(q, generic("x.tunnel.com", "NULL", b"\x00" * 700),
                                             rrset("x.tunnel.com", "TXT", '"abc" "de"'))))
        self.assertEqual(answer_payload_bytes(e), 700 + 7)

    def test_dotted_label(self):
        e = restore_raw_names(event(raw_query([b"x.y", b"tunnel", b"com"])))
        self.assertTrue(is_dotted_label(e))
        self.assertEqual(e["dns"]["qname"], "x.y.tunnel.com")
        self.assertEqual(e["tunframe"]["qname_labels"], ["x.y", "tunnel", "com"])
        self.assertEqual(query_payload_bytes(e), 3)            # the dot inside the label is payload
        self.assertEqual(query_name_problem(e["dns"]["qname"], True), "non_dns_character")
        q = query_from_event(e)
        self.assertEqual(q.labels, ("x.y", "tunnel", "com"))

    def test_binary_name_is_exact(self):
        e = restore_raw_names(event(raw_query([b"\xff\x00\xe4", b"tunnel", b"com"])))
        self.assertEqual(e["dns"]["qname"], "\xff\x00\xe4.tunnel.com")
        self.assertEqual(query_payload_bytes(e), 3)

    def test_unreadable_malformed_packet_carries_nothing(self):
        # Shorter than a DNS header, or empty: the protocol filter drops it, the run goes on.
        for payload in (base64.b64encode(b"\x00" * 5).decode(), "", None):
            for qr, direction in ((False, "up"), (True, "down")):
                e = event(b"\x00" * 12, qname="x.tunnel.com", qr=qr)
                e["extracted"]["dns_payload"] = payload
                e["dns"]["malformed-packet"] = True
                restore_raw_names(e)
                self.assertIn("header", e["tunframe"]["wire_error"])
                self.assertEqual(set(channel_bytes(e, direction).values()), {0})
                self.assertEqual(query_payload_bytes(e), 0)
                self.assertEqual(protocol_violation(e), "malformed_packet")

    def test_no_question(self):
        data = struct.pack("!HHHHHH", 1, 0x0100, 0, 0, 0, 0)
        e = restore_raw_names(event(data, qname="-", qtype="-"))
        self.assertEqual(e["dns"]["qname"], "-")
        self.assertEqual(get_registered_domain(e), "")


class RegisteredDomainTest(unittest.TestCase):
    """Query names may contain any byte; the eTLD+1 follows the labels, never URL syntax."""

    def test_url_characters_do_not_hide_or_move_the_domain(self):
        self.assertEqual(registered_domain("a:b.tunnel.com"), "tunnel.com")
        self.assertEqual(registered_domain("data/evil.tunnel.com"), "tunnel.com")
        self.assertEqual(registered_domain("q?x.tunnel.com"), "tunnel.com")
        self.assertEqual(registered_domain("h#x.tunnel.com"), "tunnel.com")
        self.assertEqual(registered_domain("[a].tunnel.com"), "tunnel.com")
        self.assertEqual(registered_domain("a.tunnel.com/x.org"), "com/x.org")
        self.assertEqual(registered_domain("a.b.com@tunnel.com"), "com@tunnel.com")
        self.assertEqual(subdomain_labels("x@y.tunnel.com"), ["x@y"])
        self.assertEqual(subdomain_labels("\xa0a.b.tunnel.com"), ["\xa0a", "b"])

    def test_case_folding_is_ascii_only(self):
        self.assertEqual(normalize_name("A.\xc0BC.COM."), "a.\xc0bc.com")
        self.assertNotEqual(registered_domain("x.\xc0bc.com"), registered_domain("x.\xe0bc.com"))
        self.assertEqual(registered_domain("x.EXAMPLE.CO.UK"), "example.co.uk")


if __name__ == "__main__":
    unittest.main()
