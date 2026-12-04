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

def compute(packets: list[dict], node: int | None = None) -> list[dict]:
    """Computes metrics for a single node
    Takes a list of packet dictionaries and a single node
    Returns a list of dictionaries with metrics filled in
    """
    node_ip = _detect_node_ip(packets)

    requests_sent = 0
    requests_received = 0
    replies_sent = 0
    replies_received = 0

    request_bytes_sent = 0
    request_bytes_received = 0
    request_data_sent = 0
    request_data_received = 0

    pending_sent_requests = {}
    pending_received_requests = {}

    rtts_sec = []
    reply_delays_sec = []
    hop_counts = []

    for pkt in packets:
        icmp_type = pkt["icmp_type"]
        src = pkt["src"]
        dst = pkt["dst"]
        key_req = (src, dst, pkt["icmp_id"], pkt["seq"])
        key_rep = (dst, src, pkt["icmp_id"], pkt["seq"])

        if icmp_type == 8:
            if src == node_ip:
                requests_sent += 1
                request_bytes_sent += pkt["frame_len"]
                request_data_sent += pkt["data_len"]
                pending_sent_requests[key_req] = pkt
            elif dst == node_ip:
                requests_received += 1
                request_bytes_received += pkt["frame_len"]
                request_data_received += pkt["data_len"]
                pending_received_requests[key_req] = pkt

        elif icmp_type == 0:
            if dst == node_ip:
                replies_received += 1
                req = pending_sent_requests.pop(key_rep, None)
                if req is not None:
                    rtts_sec.append(pkt["time"] - req["time"])
                    hop_counts.append((_initial_ttl(pkt["ttl"]) - pkt["ttl"]) + 1)
            elif src == node_ip:
                    replies_sent += 1
                    req = pending_received_requests.pop(key_rep, None)
                    if req is not None:
                        reply_delays_sec.append(pkt["time"] - req["time"])
                        