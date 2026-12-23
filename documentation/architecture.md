# Architecture

![TunFrame architecture](docker_architecture.png)

TunFrame runs an isolated DNS environment in Docker ([`docker/docker-compose.yml`](../docker/docker-compose.yml)) and a controller on the host ([`main.py`](../main.py)) that drives it, feeds the DNS log to the detectors and evaluates them.

## Services

| Container | Profile | Role | Address |
| --- | --- | --- | --- |
| `resolver` | `essential` | BIND recursive resolver that every client queries. Forwards the tunnel domains to the simulated root server and everything else to `global.public_resolver`. Published on the host as `127.0.0.1:9999` (loopback only, for manual queries such as `dig @127.0.0.1 -p 9999`) | `172.16.0.2` (`client-network`), `10.1.1.1` (`internet`) |
| `root-simulator` | `essential` | BIND server standing in for the root: forwards the tunnel domains to the TLD server | `10.5.5.5` (`internet`) |
| `tld-simulator` | `essential` | BIND server standing in for the TLD: forwards the tunnel domains to the tunnel server | `10.10.10.10` (`internet`), `192.168.1.1` (`server-network`) |
| `dnscollector` | `essential` | [DNS-collector](https://github.com/dmachard/DNS-collector) on the resolver's network stack; writes every query and response the resolver sees as one JSON line to `docker/dns-collector/logs/dnslogs.json`, with the query name's bytes (`extract` transform) and its `suspicious` flags (thresholds in `docker/dns-collector/config/config.yml`) | shares `resolver` |
| `pcap-replayer` | `essential` | `tcpreplay` on a dummy interface `replay0` in the resolver's network stack; replays the benign and tunnel pcaps from `traffic.pcap_path` (mounted at `/app`); with `output.capture_pcaps` it also records each window's DNS traffic with `tcpdump` on `replay0` and the client-network interface | shares `resolver` |
| `dnsexfiltrator-client` | `dnsexfiltrator` | Exfiltration client, see [DNSExfiltrator](dnsexfiltrator.md) | `172.16.40.40` (`client-network`) |
| `dnsexfiltrator-server` | `dnsexfiltrator` | Exfiltration server, the authoritative end of the tunnel domains | `192.168.4.4` (`server-network`) |

Networks: `client-network` `172.16.0.0/16`, `server-network` `192.168.0.0/16`, `internet` `10.0.0.0/8`.

`main.py` starts the `essential` profile during setup and the `dnsexfiltrator` profile when the first DNSExfiltrator configuration begins, and stops everything at the end of the run.

## The simulated DNS hierarchy

The BIND configurations are generated at every run start by [`config/dns_config_generator.py`](../config/dns_config_generator.py) from the templates in [`config/templates/`](../config/templates/). For every **routed domain** it writes a forward zone:

```text
resolver ──► root-simulator ──► tld-simulator ──► dnsexfiltrator-server (192.168.4.4)
```

The forward zones are `forward only`: if the next server does not answer, the query fails with SERVFAIL instead of being resolved over the internet. All three servers have the same cache limits (`max-cache-ttl 3600`, `max-ncache-ttl 60`), see [The resolver chain](network-model.md#the-resolver-chain).

The routed domains are the `domains` of all DNSExfiltrator configurations. `traffic.tunnel.tunneling_domains` is not routed: it only declares the tunnel domains inside a replayed pcap (see [Configuration](configuration.md#tunnel-traffic)). Replayed traffic never reaches BIND at all, see below. The routed domains are also exempt from DNSSEC validation (`validate-except`). Every other name is forwarded by the resolver to the public resolver, so benign traffic resolves normally.

Before each window TunFrame empties the caches of all three BIND servers (`rndc flush`, over a loopback-only control channel whose key is generated per run), so every configuration reaches its own server instead of cached answers of the previous one. With `network_model.flush_all_caches: false` it flushes only the domains of each DNSExfiltrator configuration (`rndc flushtree`).

With `network_model.shadow_cache.validate_live` the root simulator logs every query the resolver forwards to it (`docker/root-simulator/cache/queries.log`), see [Validation against BIND](network-model.md#validation-against-bind).

## Where the detectors get their data

The collector stands for a passive monitor on the link between the clients and the resolver, see [Network model](network-model.md).

The collector writes two sources into the same log: the resolver's own traffic (the DNSExfiltrator client's queries and every answer of the simulated hierarchy, kept to `client-network` addresses by `docker/dns-collector/config/ip_keeplist.txt`) and the packets `tcpreplay` sends out of the dummy interface `replay0`. A dummy interface discards what it sends, so replayed packets are captured exactly as sent (queries and the recorded responses, after [remapping](network-model.md#remapping) with the addresses of the network model) but never answered by the resolver. Together the log holds the complete traffic of a run. `main.py` follows this log ([`detection/detector_base/readfile.py`](../detection/detector_base/readfile.py)) and hands every line to every detector. The log is cleared once at setup, while the collector is stopped, and never truncated during a run; each phase reads from the byte offset where it started.

Each source has its own sniffer, bound to one interface: `sniffer` to the resolver's `client-network` interface, `sniffer_replay` to `replay0`. A sniffer on all interfaces would log a replayed packet with a `172.16.0.0/16` address twice, and the afpacket sniffer of v3.3.9 cannot exclude an interface. Docker chooses the interface names, so `docker/pcap-replayer/entrypoint.sh` looks up the interface that holds `172.16.0.2`, creates `replay0` and writes `docker/dns-collector/config/config.generated.yml` from `config.yml`. The `pcap-replayer` container is healthy once both exist; the collector starts only then.

The collector keeps up to `global.worker.buffer-size` (65536) DNS messages per worker in its buffers (the sniffers read their buffer size only from there; the default is 256). A worker whose buffer is full drops messages without back pressure and logs `buffer is full, N dnsmessage(s) dropped` (`docker logs dnscollector`); packets the kernel drops before the sniffer reads them leave no trace, and v3.3.9 cannot enlarge that socket buffer. If tunnel lines are missing at a high benign `pps`, check that log first, then lower `pps`. The evaluation may run seconds behind the log; a phase that ends by its timer (or because its tunnel finished) still evaluates every line logged up to that moment, see [Run lifecycle](run-lifecycle.md#how-a-window-ends).

### What the collector decodes, and what TunFrame reads from the raw message

Every line carries the collector's JSON fields and, through `extract.add-payload` (`docker/dns-collector/config/config.yml`), the whole DNS message base64-encoded (`extracted.dns_payload`). TunFrame parses that message itself ([`detection/wire.py`](../detection/wire.py)) wherever the JSON of DNS-collector v3.3.9 is lossy:

| Collector JSON | Behaviour (v3.3.9, `dnsutils/dns_parser.go`, `edns_parser.go`) | TunFrame |
| --- | --- | --- |
| `dns.qname` | labels joined with `.`, not escaped; bytes that are not UTF-8 become U+FFFD; the root name is `""`; with several questions the **last** one; `"-"` without a question | name from the raw labels, one Latin-1 character per byte; a label containing the byte 0x2E is marked (`tunframe.dotted_label`) |
| `dns.qtype` | mnemonic; every type outside its table (0–259, TA, DLV) is `"UNKNOWN"`; 259 is called `AMTRELAY` (IANA: 260) | number from the raw message (`tunframe.qtype_num`) |
| record `name` | like `dns.qname`: bytes that are not UTF-8 become U+FFFD | name from the raw owner labels, one Latin-1 character per byte |
| `rdata` | decoded only for A, AAAA, CNAME, NS, PTR, MX, SRV, SOA, TXT (strings concatenated, length octets dropped), SVCB and HTTPS; every other type (NULL, DNAME, DNSKEY, DS, RRSIG, CAA, unknown, ...) is `"-"`; empty RDATA is `""` | sizes from RDLENGTH, bytes per data channel (`tunframe.channels`); text restored from the raw RDATA, one Latin-1 character per byte, except for A, AAAA, SOA, SVCB and HTTPS ([Detectors](detectors.md#what-reaches-detect)) |
| `edns` | present on every line (zeroes without OPT); option data decoded only for ECS (`CSUBNET`) and Extended DNS Errors (`ERRORS`), all other options `"-"`, no option length | option bytes from the raw OPT record |
| (none) | bytes after the last record have no field of their own | counted as channel `rest` |
| `dns.malformed-packet` | set when a name breaks the rules (pointer not to prior data, label type 0x40/0x80, name over 255 bytes), a section runs past the end, a second OPT or an OPT with a non-root name, an ECS option with an unknown family, an SVCB/HTTPS record with a compressed target name (RFC 9460 forbids it; Apple's resolvers send it, BIND rejects it too); for a truncated response (`tc`) only when records are cut off | used as is by the protocol filter ([Detectors](detectors.md#what-reaches-detect)) |
| `dns.rcode` | `"-"` for queries; with EDNS the full extended RCODE (e.g. `BADCOOKIE`) | as is |

The collector does not change letter case (its `normalize` transform is off). The raw message is required: a line without `dns_payload` ends the run with `MissingRawMessage` (`extract.add-payload` is off), so logs recorded without it cannot be evaluated. Only a packet the collector marked as malformed may be empty; the protocol filter drops it.

Live metrics (DNS rates, record details, transfer progress, CPU and memory per container) are sampled from the same log, the DNSExfiltrator server log and `docker stats` by [`detection/monitoring.py`](../detection/monitoring.py); they never influence what the detectors see.
