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

    total_rtt_sec = sum(rtts_sec)
    avg_rtt_ms = round((total_rtt_sec / len(rtts_sec)) * 1000, 2) if rtts_sec else 0.0
    throughput_kbps = round((request_bytes_sent / 1000) / total_rtt_sec, 1) if total_rtt_sec else 0.0
    goodput_kbps = round((request_data_sent / 1000) / total_rtt_sec, 1) if total_rtt_sec else 0.0
    avg_reply_delay_us = (
        round((sum(reply_delays_sec) / len(reply_delays_sec)) * 1000000, 2)
        if reply_delays_sec
        else 0.0
    )
    avg_hop_count = round(sum(hop_counts) / len(hop_counts), 2) if hop_counts else 0.0

    metrics = [
        ("Size", "Requests Sent", requests_sent),
        ("Size", "Requests Received", requests_received),
        ("Size", "Replies Sent", replies_sent),
        ("Size", "Replies Received", replies_received),
        ("Size", "Request Bytes Sent", request_bytes_sent),
        ("Size", "Request Bytes Received", request_bytes_received),
        ("Size", "Request Data Sent", request_data_sent),
        ("Size", "Request Data Received", request_data_received),
        ("Time", "Average RTT (ms)", avg_rtt_ms),
        ("Time", "Request Throughput (kB/sec)", throughput_kbps),
        ("Time", "Request Goodput (kB/sec)", goodput_kbps),
        ("Time", "Average Reply Delay (us)", avg_reply_delay_us),
        ("Distance", "Average Request Hop Count", avg_hop_count),
    ]

    return [
        {
            "Node": node,
            "Category": category,
            "Metric": metric,
            "Value": value,
        }
        for category, metric, value in metrics
    ]


def write_csv(rows: list[dict], output_filename: str = "project_2_output.csv") -> str:
    # Creates the csv with all relevant information
    with open(output_filename, "w", encoding="utf-8") as f:
        f.write("Node,Category,Metric,Value\n")
        for row in rows:
            f.write(f"{row['Node']},{row['Category']},{row['Metric']},{row['Value']}\n")
    return output_filename

if __name__ == "__main__":
    import argparse
    from filter_packets import filter
    from packet_parser import parse

    parser = argparse.ArgumentParser(
        description="Compute ICMP metrics from a Wireshark capture."
    )
    parser.add_argument("input_file")
    parser.add_argument("--node", type=int, default=1)
    args = parser.parse_args()

    filtered_file = filter(args.input_file)
    parsed_packets = parse(filtered_file)
    results = compute(parsed_packets, node=args.node)
    for row in results:
        print(f"{row['Node']},{row['Category']},{row['Metric']},{row['Value']}")