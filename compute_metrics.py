#!/bin/python

from collections import Counter

def _detect_node_ip(packets: list[dict]) -> str:
    # Identify the node's IP address
    if not packets:
        raise ValueError("Packet list is empty; cannot determine node IP.")
    ip_counts = Counter()
    for pkt in packets:
        ip_counts[pkt["src"]] += 1
        ip_counts[pkt["dst"]] += 1
    return ip_counts.most_common(1)[0][0]

def _initial_ttl(ttl: int) -> int:
    # Uses remaining ttl to estimate the original
    if ttl <= 64:
        return 64
    if ttl <= 128:
        return 128
    return 255

