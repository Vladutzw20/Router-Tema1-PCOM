# Dynamic ARP Router — IPv4 Dataplane

A C implementation of a router's dataplane: IPv4 forwarding with Longest Prefix Match (via a binary Trie), dynamic ARP resolution with packet queueing, and ICMP error reporting. Built as a network programming assignment, validated with Wireshark packet captures.

**Author:** Florian-Vlăduț Gîlcă — 323CA, POLITEHNICA Bucharest

## Table of Contents
- [Overview](#overview)
- [Task 1 — IPv4 Forwarding](#task-1--ipv4-forwarding-dataplane)
- [Task 2 — Longest Prefix Match via Trie](#task-2--longest-prefix-match-via-trie)
- [Task 3 — Dynamic ARP Protocol](#task-3--dynamic-arp-protocol)
- [Task 4 — ICMP Protocol](#task-4--icmp-protocol)
- [Build & Run](#build--run)
- [Project Structure](#project-structure)

## Overview

The router receives raw Ethernet frames, decides whether each IPv4 packet should be routed, resolves the next hop's MAC address on demand, and forwards the packet — or reports an error via ICMP if it can't. The four tasks below build on each other: forwarding logic depends on route lookup, which depends on ARP resolution, which is complemented by ICMP for error signaling.

## Task 1 — IPv4 Forwarding (Dataplane)

Implements the core routing decision path executed for every incoming frame (in `recv_from_any_link`):

1. **L2 validation** — accept only frames addressed to this interface's MAC or to the broadcast address (`FF:FF:FF:FF:FF:FF`, used for ARP); drop everything else.
2. **Destination check** — parse the IP header; if the packet targets the router's own IP, hand it off to ARP/ICMP handling instead of forwarding it.
3. **Checksum validation (RFC 1071)** — zero out the checksum field, recompute over the header, and compare against the original. IP's one's-complement checksum is endian-independent by construction, so `ntohs`/`htons` must be applied symmetrically or the validation breaks. Packets that fail are dropped.
4. **TTL handling** — decrement TTL; if it was already 0 or 1, drop the packet and reply with an ICMP Time Exceeded message.
5. **Longest Prefix Match** — look up the routing table to get the outgoing interface and next hop.
6. **Checksum recomputation** — TTL changed, so the IP checksum is recalculated and rewritten.
7. **L2 re-encapsulation** — rewrite the Ethernet header: source MAC becomes the outgoing interface's MAC, destination MAC becomes the next hop's MAC (from the ARP cache, or queued pending resolution).
8. **Transmission** — send the finished packet via `send_to_link`.

**Verification (Wireshark, `ping` from h0 → h1):**

![IPv4 forwarding packet capture](docs/subiect1.png)

The capture shows the full sequence: h0 issuing an ARP request for the gateway, the router replying, the ICMP Echo Request entering the router (TTL 64→63), the router queueing it while resolving h1's MAC via a second ARP exchange, and finally successful forwarding — with no further ARP overhead on subsequent packets, confirming the routing table and ARP cache both work correctly under sustained traffic.

## Task 2 — Longest Prefix Match via Trie

The routing table lookup is implemented as a binary Trie over the bits of the IPv4 address, rather than a linear scan.

**Structure** — each `trie_node` has:
- `left` / `right`: children for the current bit being 0 or 1
- `entry`: a `route_table_entry`, populated only on terminal nodes that mark the end of a valid prefix; `NULL` on intermediate nodes

**Insertion** — for each routing table entry: convert prefix and mask to host byte order, count the set bits in the mask to get the prefix length, then walk the tree bit-by-bit from the MSB, allocating nodes as needed, and store the route at the node reached after `prefix_length` steps.

**Lookup (`get_best_route`)** — walk the Trie from the root following the destination IP's bits. At every node with a non-null `entry`, update a `best_match` pointer — since the walk goes strictly deeper, the last valid entry seen is guaranteed to be the longest matching prefix. The walk stops early on a `NULL` child or after 32 bits.

**Why a Trie:** lookup cost depends only on IP address length (32 bits, fixed), not on the number of routing table entries — O(1) with respect to table size, versus O(n) for a linear scan.

## Task 3 — Dynamic ARP Protocol

A full dynamic ARP module: generates requests, processes replies, maintains a local cache, and suspends in-flight packets without dropping them.

1. **Cache lookup (`get_mac_from_cache`)** — before forwarding, the router looks up the next hop's IP in `arp_cache`. On a hit, the packet is rewritten and sent immediately. On a miss, resolution starts.
2. **Queueing + ARP Request** — the pending packet (full payload + length) is stored in `arp_queue`. A new ARP Request is built: L2 destination is broadcast, `ethertype` is `0x0806`; ARP fields are `hw_type=1`, `proto_type=0x0800`, `opcode=1` (Request); source IP/MAC are the router's own, target IP is the unresolved next hop, target MAC is left zeroed.
3. **Reply processing** — incoming `0x0806` frames go to `handle_arp`. On an ARP Reply (`opcode=2`), the sender's IP and MAC are extracted and added to `arp_cache`.
4. **Queue flush** — after a cache update, `arp_queue` is drained: for each queued packet, the next hop is recomputed via the Trie; if it matches the newly resolved IP, the packet is finalized with the new MAC and sent; otherwise it's kept for a later resolution.

**Verification (Wireshark, ARP-filtered capture):**

![ARP resolution packet capture](docs/subiect3.png)

The capture shows a full bidirectional Request/Reply exchange: h0 broadcasting for the router's MAC, the router replying directly, then — once the router itself needs to reach h0 with a reply and finds an empty cache — the router broadcasting its own ARP Request, receiving the reply, caching the MAC, and immediately flushing the queued ICMP packet to its destination.

## Task 4 — ICMP Protocol

IP handles routing but has no built-in mechanism for error reporting or reachability testing — that's ICMP's role. The router acts as an active participant, not just a forwarder, implementing three message types:

1. **Echo Request / Reply** — when a host pings the router's own IP, `handle_ipv4` detects the match and rewrites the existing packet in place: type becomes Echo Reply (0/0), ICMP checksum is recalculated, IP and MAC source/destination are swapped, and the IPv4 checksum is recalculated. The rest of the payload (identifier, sequence number) is left untouched per RFC.
2. **Time Exceeded** — if TTL reaches 0 or 1, the packet is dropped and `send_icmp_error` is called with Type 11 / Code 0.
3. **Destination Unreachable** — if the Trie lookup returns no valid route, the packet is dropped and `send_icmp_error` is called with Type 3 / Code 0.
4. **Error packet construction** — `send_icmp_error` builds a new packet from scratch: the ICMP payload contains the original IPv4 header plus the first 8 bytes of the original payload (`sizeof(struct ip_hdr) + 8` bytes copied in), with a new ICMP + IPv4 header where the destination is the original sender and the source is the router's own interface.

**Verification:** forced a TTL expiry with `ping -t 1 h1` and captured the result in both the terminal and Wireshark.

![ICMP Time Exceeded packet capture](docs/subiect4.png)

The terminal shows `From 192.168.0.1 icmp_seq=1 Time to live exceeded` instead of a normal reply, confirming the router refused to forward the expired packet. The Wireshark capture confirms the generated error packet: source `192.168.0.1` (the router), destination `192.168.0.2` (the original sender), with the original IP header visible encapsulated in the ICMP payload.

## Build & Run

```bash
make              # builds the router binary
make run_router0  # runs on router0's routing table
make run_router1  # runs on router1's routing table
make clean        # removes build artifacts
```

## Project Structure

```
.
├── include/
│   ├── router_types.h  # shared packet_info struct
│   ├── trie.h           # Task 2 — LPM trie interface
│   ├── arp.h             # Task 3 — ARP interface
│   ├── icmp.h            # Task 4 — ICMP interface
│   └── forwarding.h      # Task 1 — dataplane interface
├── src/
│   ├── trie.c             # Task 2 — Trie + Longest Prefix Match
│   ├── arp.c               # Task 3 — cache, requests, replies, queue flush
│   ├── icmp.c               # Task 4 — ICMP error packet construction
│   ├── forwarding.c          # Task 1 — IPv4 dataplane logic
│   └── main.c                 # program entry point / receive loop
├── lib/                # course-provided skeleton (queue, list, lib helpers)
├── docs/
│   ├── subiect1.png     # Wireshark capture — IPv4 forwarding
│   ├── subiect3.png      # Wireshark capture — ARP resolution
│   └── subiect4.png       # Wireshark capture — ICMP Time Exceeded
├── rtable0.txt          # routing table for router 0
├── rtable1.txt          # routing table for router 1
└── Makefile
```
