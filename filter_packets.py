#!/bin/python

import os

ETH_HEADER_LEN = 14
ICMP_HEADER_LEN = 8


def read_blocks(filename):
    """Split a Wireshark text export into one list of lines per packet.
    Every packet block starts with the 'No.     Time ...' header line."""
    blocks = []
    current = []
    with open(filename, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\r\n")
            if line.startswith("No."):
                if current:
                    blocks.append(current)
                current = [line]
            elif current:
                current.append(line)
    if current:
        blocks.append(current)

    # drop trailing blank lines from each block
    for block in blocks:
        while block and block[-1].strip() == "":
            block.pop()
    return blocks


def hex_bytes(block):
    """Decode the 16-byte hex column before the ASCII display."""
    data = bytearray()
    for line in block[2:]:
        offset = line[:4]
        if line[4:6] == "  " and all(c in "0123456789abcdef" for c in offset):
            data.extend(bytes.fromhex(line[6:53]))
    return data


def is_echo(data):
    """True if the raw frame bytes are an IPv4 ICMP Echo Request/Reply."""
    ip = ETH_HEADER_LEN
    if len(data) < ip + 20 + ICMP_HEADER_LEN:
        return False
    if data[12:14] != b"\x08\x00" or data[ip + 9] != 1:
        return False
    ihl = (data[ip] & 0x0F) * 4
    icmp = ip + ihl
    if ihl < 20 or len(data) < icmp + ICMP_HEADER_LEN:
        return False
    return data[icmp] in (0, 8)


def filter(input_file: str, dataset=None) -> str:
    """Filter input_file down to ICMP echo request/reply packets.
    Writes <dataset>_filtered.txt and returns that filename."""
    if dataset is None:
        dataset = os.path.splitext(os.path.basename(input_file))[0]
    filename = f"{dataset}_filtered.txt"
    blocks = read_blocks(input_file)
    with open(filename, "w", encoding="utf-8") as f:
        for block in blocks:
            if is_echo(hex_bytes(block)):
                f.write("\n".join(block) + "\n\n")
    return filename


if __name__ == "__main__":
	import  argparse
	parser= argparse.ArgumentParser()
	
	parser.add_argument("input_file", help="Wireshark  text export")
	args = parser.parse_args()
	output_file = filter(args.input_file)
	print(f"Wrote {output_file}")
