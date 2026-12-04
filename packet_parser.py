#!/bin/python


from filter_packets import ETH_HEADER_LEN, ICMP_HEADER_LEN, hex_bytes, read_blocks


def ip_to_str(b):
    return ".".join(str(x) for x in b)


def parse_summary(block):
    """Return (number, time) from the summary line under the 'No.' header."""
    number, time, _ = block[1].split(maxsplit=2)
    return int(number), float(time)


def parse_packet(block):
    number, time = parse_summary(block)
    data = hex_bytes(block)

    ip = ETH_HEADER_LEN
    ihl = (data[ip] & 0x0F) * 4
    ip_total_len = int.from_bytes(data[ip + 2:ip + 4], "big")
    icmp = ip + ihl

    icmp_type = data[icmp]
    return {
        "number": number,
        "time": time,
        "src": ip_to_str(data[ip + 12:ip + 16]),
        "dst": ip_to_str(data[ip + 16:ip + 20]),
        "frame_len": len(data),
        "ip_total_len": ip_total_len,
        "ttl": data[ip + 8],
        "icmp_type": icmp_type,
        "type": "request" if icmp_type == 8 else "reply",
        "icmp_id": int.from_bytes(data[icmp + 4:icmp + 6], "big"),
        "seq": int.from_bytes(data[icmp + 6:icmp + 8], "big"),
        "data_len": ip_total_len - ihl - ICMP_HEADER_LEN,
    }


def parse(filename: str):
    """Parse every packet in a filtered file. Returns a list of dicts."""
    return [parse_packet(block) for block in read_blocks(filename)]

if __name__ == "__main__":
    import argparse
    import json

    parser = argparse.ArgumentParser(
        description="Parse packets from a filtered Wireshark text export."
    )
    parser.add_argument("input_file", help="Filtered text file")
    args = parser.parse_args()

    packets = parse(args.input_file)
    print(json.dumps(packets, indent=2))
