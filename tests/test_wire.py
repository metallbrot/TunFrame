"""Exact DNS fields from the collector's raw payload (detection/wire.py) and their use."""
import base64
import os
import struct
import tempfile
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
    _EXTRACT, answer_payload_bytes, apply_subdomain_case, channel_bytes, get_registered_domain, get_txt_content,
    is_dotted_label, load_domain_list, normalize_name, normalize_tunneling_domains, query_name_problem,
    query_payload_bytes, registered_domain, restore_raw_names, split_name, subdomain_labels,
)
from detection.paxson_bound import CASE_LOWER, hop_record, query_from_event, query_name, unescape_labels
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
        self.assertEqual(m.rest, r[-16:-3])   # the cut-off record: owner pointer, header, one RDATA byte
        self.assertIsNone(wire.parse(r[:11]))

    def test_bytes_after_the_last_record_are_kept(self):
        q = query("ab.tunnel.com").to_wire()
        r = response(query("ab.tunnel.com"), rrset("ab.tunnel.com", "A", "1.2.3.4")).to_wire()
        for data, rest_of in ((q, {"name": 2, "edns": 0, "records": 0}),
                              (r, {"answer": 4, "authority": 0, "additional": 0, "edns": 0})):
            plain, m = wire.parse(data), wire.parse(data + b"\xffsecret")
            self.assertIsNone(m.error)
            self.assertEqual((plain.rest, m.rest), (b"", b"\xffsecret"))
            self.assertEqual(wire.channel_bytes(m, 2), {**rest_of, "rest": 7})
            for records in (True, False):
                self.assertEqual(hop_record(m, records)[4:], hop_record(plain, records)[4:] + b"\xffsecret")

    def test_a_question_cut_off_after_its_name_is_rest(self):
        data = raw_query([b"x", b"tunnel", b"com"])
        m = wire.parse(data[:-3])
        self.assertEqual((m.questions, m.rest), ([], data[12:-3]))

    def test_broken_option_data_stays_in_the_hop_record(self):
        # An option that claims 200 bytes but has 3, i.e. RDATA the option walk cannot rebuild.
        options = b"\xfd\xe9\x00\xc8abc"
        opt = b"\x00" + struct.pack("!HHIH", 41, 1232, 0, len(options)) + options
        data = bytearray(raw_query([b"x", b"tunnel", b"com"]) + opt)
        data[11] = 1   # ARCOUNT
        m = wire.parse(bytes(data))
        self.assertIsNone(m.error)
        self.assertEqual(m.opt.rdata, options)
        self.assertIn(options, hop_record(m, records=True))

    def _texts(self, *rrsets):
        data = response(query("x.tunnel.com"), *rrsets).to_wire()
        return [wire.rdata_text(data, rr) for rr in wire.parse(data).answer]

    def test_rdata_text_is_one_character_per_byte(self):
        every = bytes(range(256))
        self.assertEqual(self._texts(
            rrset("x.tunnel.com", "CNAME", "\\255y.tunnel.com."), rrset("x.tunnel.com", "NS", "ns.tunnel.com."),
            rrset("x.tunnel.com", "PTR", "."), rrset("x.tunnel.com", "DNAME", "d.tunnel.com."),
            rrset("x.tunnel.com", "MX", "10 \\228.tunnel.com."), rrset("x.tunnel.com", "SRV", "1 2 53 s.tunnel.com."),
            rrset("x.tunnel.com", "TXT", '"a\\255\\000" "b"'), generic("x.tunnel.com", "NULL", every),
            generic("x.tunnel.com", "TYPE65399", b"\xff\xfe")),
            ["\xffy.tunnel.com", "ns.tunnel.com", "", "d.tunnel.com", "10 \xe4.tunnel.com", "1 2 53 s.tunnel.com",
             "a\xff\x00b", every.decode("latin-1"), "\xff\xfe"])

    def test_rdata_text_keeps_the_collectors_text_of_decoded_types(self):
        self.assertEqual(self._texts(rrset("x.tunnel.com", "A", "1.2.3.4"), rrset("x.tunnel.com", "AAAA", "::1"),
                                     rrset("x.tunnel.com", "HTTPS", "1 .")), [None] * 3)

    def test_rdata_that_breaks_its_type_is_returned_as_sent(self):
        head = raw_query([b"x", b"tunnel", b"com"])
        for rtype, rdata in ((1, b"\xffABCDE"), (28, b"\xff"), (16, b"\x09ab"), (5, b"\x01a\x00junk"), (5, b"\xc0\xff"),
                             (15, b"\x01"), (33, b"\x00\x01"), (5, b"")):
            data = bytearray(head + b"\xc0\x0c" + struct.pack("!HHIH", rtype, 1, 0, len(rdata)) + rdata)
            data[2], data[7] = data[2] | 0x80, 1   # QR, ANCOUNT
            m = wire.parse(bytes(data))
            self.assertIsNone(m.error)
            self.assertEqual(wire.rdata_text(bytes(data), m.answer[0]), rdata.decode("latin-1"))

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
        self.assertEqual(wire.channel_bytes(wire.parse(q.to_wire()), 2), {"name": 2, "edns": 14, "records": 0, "rest": 0})
        r = response(query("ab.tunnel.com"), generic("ab.tunnel.com", "NULL", b"\x01" * 50))
        r.additional.append(rrset("ns.tunnel.com", "A", "1.2.3.4"))
        self.assertEqual(wire.channel_bytes(wire.parse(r.to_wire()), 0),
                         {"answer": 50, "authority": 0, "additional": 4, "edns": 0, "rest": 0})


class EventTest(unittest.TestCase):
    def test_restore_from_payload(self):
        e = restore_raw_names(event(query("aBc.De.tunnel.com", "TYPE65399"), qname="garbled", qtype="UNKNOWN"))
        self.assertEqual(e["dns"]["qname"], "aBc.De.tunnel.com")
        self.assertEqual(e["tunframe"]["qtype_num"], 65399)
        self.assertEqual(query_payload_bytes(e), 5)
        self.assertEqual(channel_bytes(e, "up"), {"name": 5, "edns": 0, "records": 0, "rest": 0})
        self.assertEqual(query_from_event(e).qtype, 65399)   # no "UNKNOWN" error

    def test_answer_bytes_are_rdlength(self):
        q = query("x.tunnel.com", "NULL")
        e = restore_raw_names(event(response(q, generic("x.tunnel.com", "NULL", b"\x00" * 700),
                                             rrset("x.tunnel.com", "TXT", '"abc" "de"'))))
        self.assertEqual(answer_payload_bytes(e), 700 + 7)

    def test_answers_are_restored_from_the_raw_message(self):
        owner = "\\255\\228.tunnel.com"
        r = response(query(owner, "TXT"), rrset(owner, "TXT", '"\\255\\000abc"'), generic(owner, "NULL", b"\x80\x81"),
                     rrset(owner, "CNAME", "\\254.tunnel.com."), rrset(owner, "A", "1.2.3.4"))
        r.authority.append(rrset("tunnel.com", "NS", "\\253.tunnel.com."))
        r.additional.append(rrset("\\253.tunnel.com", "A", "5.6.7.8"))
        e = event(r, qtype="TXT")
        bad = "\ufffd"

        def record(name, rtype, rdata):   # as the collector writes it
            return {"name": name, "rdatatype": rtype, "class": "IN", "ttl": "60", "rdata": rdata}
        e["dns"]["resource-records"] = {
            "an": [record(bad * 2 + ".tunnel.com", "TXT", bad + "\x00abc"), record(bad * 2 + ".tunnel.com", "NULL", "-"),
                   record(bad * 2 + ".tunnel.com", "CNAME", bad + ".tunnel.com"),
                   record(bad * 2 + ".tunnel.com", "A", "1.2.3.4")],
            "ns": [record("tunnel.com", "NS", bad + ".tunnel.com")], "ar": [record(bad + ".tunnel.com", "A", "5.6.7.8")]}
        rrs = restore_raw_names(e)["dns"]["resource-records"]
        name = "\xff\xe4.tunnel.com"
        self.assertEqual(rrs, {
            "an": [record(name, "TXT", "\xff\x00abc"), record(name, "NULL", "\x80\x81"),
                   record(name, "CNAME", "\xfe.tunnel.com"), record(name, "A", "1.2.3.4")],
            "ns": [record("tunnel.com", "NS", "\xfd.tunnel.com")], "ar": [record("\xfd.tunnel.com", "A", "5.6.7.8")]})
        self.assertEqual(get_txt_content(e), ["\xff\x00abc"])
        self.assertEqual(answer_payload_bytes(e), 6 + 2 + len(r.answer[2][0].to_wire()) - len("tunnel.com") - 2 + 2 + 4)

    def test_records_without_a_counterpart_stay_as_they_are(self):
        data = response(query("x.tunnel.com"), rrset("x.tunnel.com", "A", "1.2.3.4", "5.6.7.8")).to_wire()[:-3]
        for records in ([{"name": "a", "rdata": "1"}, {"name": "b", "rdata": "2"}], [], None, "-"):
            e = event(data)
            e["dns"]["resource-records"] = {"an": records}
            restore_raw_names(e)
            if records and isinstance(records, list):
                self.assertEqual([r["name"] for r in records], ["x.tunnel.com", "b"])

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


class ReverseZoneTest(unittest.TestCase):
    """Reverse DNS names are aggregated per /24 (in-addr.arpa) and /48 (ip6.arpa), not per PSL label."""

    NIBBLES = "f.e.d.c.b.a.9.8.7.6.5.4.3.2.1.0.f.e.d.c.b.a.9.8.7.6.5.4.3.2.1.0"   # 32 nibbles
    ZONE48 = "b.a.9.8.7.6.5.4.3.2.1.0.ip6.arpa"

    def check(self, name, domain, subdomain):
        with self.subTest(name=name):
            self.assertEqual(registered_domain(name), domain)
            self.assertEqual(".".join(subdomain_labels(name)), subdomain)

    def test_ipv4(self):
        for name, domain, subdomain in (
                ("5.2.0.192.in-addr.arpa", "2.0.192.in-addr.arpa", "5"),
                ("5.2.0.192.IN-ADDR.ARPA.", "2.0.192.in-addr.arpa", "5"),
                ("daten.5.2.0.192.in-addr.arpa", "2.0.192.in-addr.arpa", "daten.5"),
                ("5.0/25.2.0.192.in-addr.arpa", "2.0.192.in-addr.arpa", "5.0/25"),   # RFC 2317
                ("01.2.0.192.in-addr.arpa", "2.0.192.in-addr.arpa", "01"),
                ("256.2.0.192.in-addr.arpa", "2.0.192.in-addr.arpa", "256"),
                ("2.0.192.in-addr.arpa", "2.0.192.in-addr.arpa", ""),
                ("0.192.in-addr.arpa", "0.192.in-addr.arpa", ""),
                ("daten.192.in-addr.arpa", "192.in-addr.arpa", "daten"),
                ("5.02.0.192.in-addr.arpa", "0.192.in-addr.arpa", "5.02"),
                ("5.256.192.in-addr.arpa", "192.in-addr.arpa", "5.256"),
                ("1.255.249.199.in-addr.arpa", "255.249.199.in-addr.arpa", "1"),
                ("a..192.in-addr.arpa", "192.in-addr.arpa", "a."),
                ("x.in-addr.arpa", "x.in-addr.arpa", ""),
                ("1.x.in-addr.arpa", "x.in-addr.arpa", "1"),
                ("\xb2.in-addr.arpa", "\xb2.in-addr.arpa", ""),   # superscript two: no ASCII digit
                ("5.\xb2.0.192.in-addr.arpa", "0.192.in-addr.arpa", "5.\xb2"),
                ("in-addr.arpa", "", "")):
            self.check(name, domain, subdomain)

    def test_ipv6(self):
        self.check(f"{self.NIBBLES}.ip6.arpa", self.ZONE48, self.NIBBLES[:39])
        self.check(f"{self.NIBBLES.upper()}.IP6.ARPA.", self.ZONE48, self.NIBBLES[:39].upper())
        self.check(self.ZONE48, self.ZONE48, "")
        self.check("7.6.ab.4.3.2.1.0.ip6.arpa", "4.3.2.1.0.ip6.arpa", "7.6.ab")
        self.check("g.1.ip6.arpa", "1.ip6.arpa", "g")
        self.check("ip6.arpa", "", "")

    def test_split_keeps_the_case_and_the_fields_join_to_the_name(self):
        ext = split_name("DaTa.B.A.Ip6.ArPa")
        self.assertEqual((ext.subdomain, ext.domain, ext.suffix), ("DaTa", "B.A", "Ip6.ArPa"))
        self.assertEqual((ext.is_private, ext.registry_suffix), (False, "Ip6.ArPa"))
        self.assertEqual(ext.fqdn, "DaTa.B.A.Ip6.ArPa")

    def test_other_names_keep_the_psl_result(self):
        for name in ("a.b.tunnel.com", "5.2.0.192.example.com", "5.2.0.192.in-addr.arpa.example.com", "1.2.home.arpa",
                     "4.3.2.1.e164.arpa", "5.2.0.192.arpa", "in-addr.arpa.com", "192.0.2.5", "x.in-addr.arpa",
                     "com", "localhost", "", "a..b.co.uk", ".com"):
            with self.subTest(name=name):
                self.assertEqual(split_name(name), _EXTRACT._extract_netloc(name, None))

    def test_case_rewrite_leaves_the_zone_alone(self):
        name = f"DaTa.{self.NIBBLES}.Ip6.Arpa."
        zone = ".b.a.9.8.7.6.5.4.3.2.1.0.Ip6.Arpa."
        self.assertEqual(apply_subdomain_case(name, "uppercase"), f"DATA.{self.NIBBLES[:39].upper()}{zone}")
        self.assertEqual(apply_subdomain_case(name, "lowercase"), f"data.{self.NIBBLES[:39]}{zone}")
        mixed = apply_subdomain_case(name, "0x20")
        self.assertTrue(mixed.endswith(zone))
        self.assertEqual(mixed.lower(), name.lower())
        self.assertEqual(apply_subdomain_case("2.0.192.In-Addr.arpa", "uppercase"), "2.0.192.In-Addr.arpa")

    def test_name_payload(self):
        for labels, payload in (([b"daten", b"5", b"2", b"0", b"192", b"in-addr", b"arpa"], 6),
                                ([b"2", b"0", b"192", b"IN-ADDR", b"arpa"], 0),
                                ([b"in-addr", b"arpa"], 0)):
            with self.subTest(labels=labels):
                e = restore_raw_names(event(raw_query(labels)))
                self.assertEqual(e["tunframe"]["name_payload"], payload)
                self.assertEqual(channel_bytes(e, "up")["name"], payload)

    def test_dotted_label(self):
        # (wire labels, payload, labels in the lowercase name stream)
        for labels, payload, stream in (
                ([b"X.5", b"2", b"0", b"192", b"in-addr", b"arpa"], 3, ["x.5"]),
                # The dotted label straddles the zone: "5." is payload and the stream keeps every label.
                ([b"5.2", b"0", b"192", b"in-addr", b"arpa"], 2, ["5.2", "0", "192", "in-addr", "arpa"]),
                # The dotted label starts the zone: no payload, nothing left of it.
                ([b"2.0", b"192", b"in-addr", b"arpa"], 0, [])):
            with self.subTest(labels=labels):
                e = restore_raw_names(event(raw_query(labels)))
                self.assertTrue(is_dotted_label(e))
                self.assertEqual(get_registered_domain(e), "2.0.192.in-addr.arpa")
                self.assertEqual(query_payload_bytes(e), payload)
                q = query_from_event(e)
                self.assertEqual(unescape_labels(query_name(q.qname, CASE_LOWER, q.labels)), stream)
                self.assertGreaterEqual(sum(map(len, stream)), payload)

    def test_tunnel_domains_and_domain_lists(self):
        self.assertEqual(normalize_tunneling_domains(["2.0.192.IN-ADDR.ARPA.", self.ZONE48]),
                         ["2.0.192.in-addr.arpa", self.ZONE48])
        with self.assertRaisesRegex(ValueError, "Use '2.0.192.in-addr.arpa'"):
            normalize_tunneling_domains(["5.2.0.192.in-addr.arpa"])
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "list.csv")
            with open(path, "w", encoding="utf-8") as f:
                f.write("1,5.2.0.192.in-addr.arpa\n2,www.example.com\n")
            self.assertEqual(load_domain_list(path), {"2.0.192.in-addr.arpa", "example.com"})


if __name__ == "__main__":
    unittest.main()
