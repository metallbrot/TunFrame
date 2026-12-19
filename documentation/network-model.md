# Network model

TunFrame models one company network. Every query a detector sees, replayed or live, comes from this network:

```text
stub clients                      recursive resolver             internet
172.16.0.0/16  ────── monitor ──────  172.16.0.2  ──────►  root/TLD simulators, public resolver
                         ▲
              what the detectors see
```

- **Stub clients** in `172.16.0.0/16` send all their DNS queries to one internal resolver.
- **The resolver** (BIND, `172.16.0.2`) answers from its cache or resolves recursively.
- **The monitor** (DNS-collector) passively reads the link between clients and resolver, vantage point "I" in Paxson et al., *Practical Comprehensive Bounds on Surreptitious Communication Over DNS* (USENIX Security 2013).

Why this vantage point:

- It is the only link where the querying host is visible. Upstream of the resolver every query has the resolver's address, so nothing can be grouped or blocked per client.
- It is complete: the monitor also sees the queries the resolver answers from its cache. An upstream monitor misses them.
- The price is that the monitor sees queries that never leave the network and so cannot leak anything. Paxson et al. remove them with a *cached query filter* (§6.1). TunFrame marks them ([shadow cache](#shadow-cache)) and lets you choose who drops them ([cache filter](#cache-filter)).

Recorded pcaps come from other networks with other addresses. [Remapping](#remapping) fits them into the model, so benign hosts and the tunnel client share one subnet and one resolver. The settings of a run are in [`network_model`](configuration.md#network-model); the results of both steps are stored in the [run directory](output.md).

## Remapping

[`scripts/pcap_remap.py`](../scripts/pcap_remap.py) rewrites the addresses of recorded pcaps. Run it once before an experiment; `main.py` only replays the files named in `config.yaml`. It needs `tcprewrite` (part of tcpreplay).

```bash
python3 scripts/pcap_remap.py --check --benign pcaps/benign.pcap     # do they fit? writes nothing
python3 scripts/pcap_remap.py --benign pcaps/benign.pcap \
    --tunnel pcaps/iodine.pcap tunnel.com --tunnel pcaps/dnscat2.pcap example.com
```

`benign.pcap` becomes `benign__remapped.pcap` next to it, with the manifest `benign__remapped.json`. The recorded file is not changed. Put the new names into `traffic`. A pcap without a manifest is replayed as it is, with a warning.

| Option | Description | Default |
| --- | --- | --- |
| `--benign PCAP` | The benign pcap | none |
| `--tunnel PCAP DOMAIN [DOMAIN ...]` | A tunnel pcap and its tunnel domains; can be repeated | none |
| `--check` | Only check the pcaps and choose the benign host | off |
| `--seed N` | Client addresses and choice of the benign host | `42` |
| `--host-selection iqr\|random`, `--fixed-host IP` | See [The benign host](#the-benign-host) | `iqr` |
| `--exclude-host IP [IP ...]` | Leave out all packets of these hosts (addresses as recorded), see [Which pcaps fit](#which-pcaps-fit) | none |
| `--benign-hosts N` | Merge the benign clients into N hosts, see [Several addresses, one device](#several-addresses-one-device) | every address is a host |
| `--window 10m` | Length of the longest tunnel window | length of the longest tunnel pcap |
| `--benign-pps N` | `traffic.benign.pps`, if it is set: the statistics then refer to the time of the replay | recorded timing |
| `--json` | Print the whole manifest | off |

Pass all pcaps of one experiment in one call. Only then is it certain that two hosts do not get the same address, and the length of the tunnel pcaps is known when the benign host is chosen. A tunnel pcap with a single client can be rewritten on its own, because that client always becomes `172.16.40.40`; give `--window` for the benign pcap then.

| Recorded | In the model |
| --- | --- |
| every server (an address that is asked or answers from port 53) | the resolver, `172.16.0.2` |
| one benign client, the *benign host* | `172.16.40.40`, the address of the live DNSExfiltrator client |
| the client in a tunnel pcap that asks for its tunnel domains most often (an error if none does) | `172.16.40.40` |
| every other client | its own address in `172.16.0.0/16`, derived from `--seed` |

The tunnel therefore runs on a host that also produces ordinary traffic, as on an infected workstation. Ports, names, payloads, TTLs and timestamps stay as recorded.

The address of a client depends on the seed, the pcap's name and its recorded address. The same recorded address in two pcaps is two hosts, because private addresses repeat between networks. `172.16.0.1` (gateway), `172.16.0.2` and `172.16.40.40` are never assigned to anyone else. Ground truth is always the registered domain, never an address.

### Which pcaps fit

A pcap must have been recorded between stub clients and their resolver. It is rejected as a whole if it contains

- an **upstream client**: an address that gets answers from more than 10 servers, with less than 90 % of them from its 3 busiest. That is how a recursive resolver behaves; a stub has at most three resolvers (`resolv.conf`) and at most asks others occasionally. Only answers count: a program on an ordinary laptop may probe all root servers although a firewall blocks it,
- a **forwarder**: an address that both sends queries and answers from port 53.

Such a pcap shows traffic *behind* a resolver. Behind one address there are many hosts, and the queries answered from the cache are missing. Mapping it to a single stub client would be wrong.

If only some hosts are at fault, the error message names them as a ready `--exclude-host` option. No host is left out without being asked for. The option applies to every pcap of the call; the script warns if an address occurs in several of them, because it may belong to different hosts, and stops if it occurs in none.

An accepted pcap can still differ from the model. The script warns about

- **several subnets**: the clients come from more than one /16 (a pcap has no netmasks). The warning also gives the number of client MAC addresses: far fewer than client addresses suggests a few devices that moved between networks,
- **several resolvers**: more than one server answered. They become one resolver with one cache,
- **IPv6**: the share of DNS packets that is lost because only IPv4 is replayed.

### Several addresses, one device

A device that was recorded in several networks has several addresses, and often several MAC addresses too, because systems randomise them per network. By default each address becomes a host. `--benign-hosts N` merges the clients of the benign pcap into N hosts if you know how many devices there were. With `--benign-hosts 1` all benign traffic comes from `172.16.40.40`, the host that also runs the tunnel.

Addresses that share a MAC address always stay together. With N > 1 these groups are spread over the hosts so that each gets a similar number of queries. The pcap does not say which groups belong to one device, so this is a guess. N cannot be larger than the number of groups. The benign host is then chosen among the merged hosts; `--fixed-host` takes any address of a host.

### The benign host

With `--host-selection iqr` (default) the benign host is an ordinary one. These clients are excluded first:

- clients active for less time than the longest tunnel window (counted in minutes with at least one query), because the tunnel would outlast their traffic. The default is the longest tunnel pcap; give `--window` for longer windows,
- clients with more than 50 % PTR queries (log analysers, scanners) or more than 10 % MX queries (mail servers).

Among the rest, the seed picks one client that lies within the interquartile range of every statistic: query rate, number of registered domains, share of minutes with traffic, and the share of each query type (A, AAAA, PTR, MX, TXT, HTTPS, other). If no client meets all of them, it picks among those that meet the most and warns.

A high query rate alone does not exclude a client; the interquartile range already favours ordinary ones.

`random` picks by seed among all clients that are not excluded. `--fixed-host` takes a given client, also an excluded one (with a warning). A pcap with a single client uses that client, with a warning. If every client is excluded, the script stops; use `--fixed-host` then.

The statistics cover the whole pcap, but a run replays only its beginning. In a long recording the chosen host may appear long after the last window has ended. The script prints when it is active and warns if its first query comes after the length of a window (10 minutes if no window is known); choose another one with `--fixed-host` or cut the pcap.

### Checks and manifest

After the rewrite every packet is compared with its source. Only the addresses may differ and they must match the map, every answered query must still have its answer (same transaction ID and 5-tuple), and every client must pass the collector's `ip_keeplist.txt`. Any difference stops the script, and no file is written. Queries that had no answer in the recording are counted, not treated as errors.

Packets the model does not cover are not replayed: IPv6 (`ipv6_dns` for DNS, `ipv6` for the rest), non-DNS traffic, the packets of `--exclude-host`, and packets that are not between a client and a server. The manifest counts them.

The manifest records the seed, the benign host, the address map, the statistics and exclusion reasons of every client, the skipped packets and the check's result. `main.py` copies the manifests of the replayed pcaps into the run directory as [`network_model.json`](output.md#network_modeljson).

## Shadow cache

Replayed packets never reach BIND, so nothing in the log says which queries a caching resolver would have answered itself. [`detection/shadow_cache.py`](../detection/shadow_cache.py) keeps the cache such a resolver would have, from the answers in the log. It marks every query with `tunframe.cached` (`true` or `false`); a response gets the mark of its query. **No line is ever removed.**

The lines are processed in log order:

- **Answers** are stored per record set (name, type, class) until `t + min(TTL, max-cache-ttl)`. A CNAME chain is cached only as long as each of its records.
- **Negative answers** last `min(SOA minimum, SOA TTL, max-ncache-ttl)` (RFC 2308): NXDOMAIN for the whole name, NODATA for the name and type. Without an SOA record they are not cached.
- **Not cached:** other response codes, truncated answers and `ANY` queries.
- **The answer to a cached query changes nothing.** The modelled resolver would not have fetched it, so it cannot extend an entry.

The limits are read from [`config/templates/resolver.conf`](../config/templates/resolver.conf) (3600 s, negative 60 s), so the shadow cache and BIND always use the same ones. It is emptied whenever BIND's caches are flushed.

To annotate a collector log afterwards:

```bash
python3 -m detection.shadow_cache docker/dns-collector/logs/dnslogs.json [--out annotated.json]
```

The command starts with an empty cache and does not know about the flushes between windows, so it can mark more queries than the run did.

### Validation against BIND

The live queries of DNSExfiltrator do pass BIND. With `shadow_cache.validate_live` the simulated root server logs every tunnel query the resolver forwards to it. After each DNSExfiltrator window the marks are compared with that log ("cached" is the positive class):

- **Precision:** share of the marked queries that were indeed not forwarded.
- **Recall:** share of the queries that were not forwarded that are marked.

Both are in `cache_validation` in the window file and in the report. A transfer normally repeats few names, so there may be few cached queries to judge; look at the counts too. Replayed queries cannot be validated.

## Cache filter

[`detectors.cache_filter`](configuration.md#detectors) decides who drops the marked queries and their answers:

| Value | Effect |
| --- | --- |
| `per_detector` (default) | Only detectors whose class sets `drops_cached_queries = True`, i.e. whose method includes such a filter |
| `all` | Every detector |
| `none` | No detector |

Dropped lines do not reach `detect()`. They still count in the leak volume that passed before the alarm (Exact windows), so volumes stay comparable between detectors. The [Paxson bound](detectors.md#paxson-bound) applies the filter with `per_detector` and `all`: a query answered from the cache does not reach the attacker and carries nothing.

**Paired ablation.** After each window the same log lines are evaluated a second time with the filter inverted for every detector and for the bound. Nothing is replayed again, and both passes end at the same line, so any difference comes from the filter. The results are in `cache_ablation` per detector, `paxson_bound_ablation` per window, and in the report. The second pass takes about as long as the detectors need for the window's lines; it is left out for a window without cached queries and for one you ended from the dashboard.

## The resolver chain

- **Same cache limits everywhere.** The simulated root and TLD servers have the resolver's limits, so no cache behind the resolver outlives the resolver's own. Switching their caches off is not an option: BIND documents that `max-cache-ttl 0` may make all queries fail with SERVFAIL.
- **Empty caches per window.** With `flush_all_caches` all three servers and the shadow cache are emptied before each window, so no window profits from the one before.
- **Tunnel queries stay inside.** The tunnel zones are `forward only`. BIND's default, `forward first`, resolves a name itself when the forwarder does not answer, which would send tunnel queries to the real domain on the internet. They now fail with SERVFAIL instead. Benign live queries still go to `global.public_resolver`.

These settings also apply to recorded pcaps and with the shadow cache switched off, except the flush, which has its own switch.

## Assumptions and limits

- **Answers stay those of the recording.** TTLs, latencies and contents come from the recorded resolver. If that resolver had a cache, it handed out already decreased TTLs, so the shadow cache expires entries too early and marks too few queries.
- **Replay rate.** The shadow cache needs the original timing. A fixed `pps` compresses time while the TTLs stay, which makes far too many queries look cached; the run warns about it.
- **No eviction.** The shadow cache has no size limit, a real one evicts entries when it is full.
- **Not modelled:** prefetching, the SERVFAIL cache, retries over TCP after truncation, and merging of identical queries that are in flight at the same time. In the last case BIND forwards one query while the shadow cache marks none as cached.
- **One resolver.** Clients that used several recorded servers share one cache in the model. The recorded servers may have answered the same name differently.
- **Merged pcaps.** Hosts from different pcaps, or from different recordings in one pcap, share a subnet and a cache that never existed together.
- **Few hosts.** A dataset with one client gives no realistic subnet; per-client baselines and false positive rates from it do not carry over to a network.
- **Moving devices.** One device that was recorded in several networks had several addresses, and each becomes a host of its own unless [`--benign-hosts`](#several-addresses-one-device) merges them. Such a pcap has fewer real hosts than the model shows, and few of them are active at the same time.
- **Iterative queries** (without the RD flag, e.g. from `dig +trace`) are replayed like all others, although a real host would send them past the resolver.
- **IPv4 and Ethernet only.** IPv6 packets are skipped; a pcap with another link type is rejected.
- **Validation** covers only live DNSExfiltrator tunnel queries, not benign or replayed traffic.

## Reproducing older runs

With the recorded pcaps, `shadow_cache.enabled: false` and `flush_all_caches: false` the evaluation gives the same results as before the network model for the same collector log (`tests/test_reproducibility.py`). The collector fix and the resolver settings above remain. Two things can therefore differ in a new run: replayed packets with addresses in `172.16.0.0/16` used to be logged twice, and unanswered tunnel queries used to leave for the internet.
