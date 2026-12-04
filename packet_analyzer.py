#!/bin/python

import os
import platform
import sys

from filter_packets import filter
from packet_parser import parse
from compute_metrics import compute, write_csv

NODES = (1, 2, 3, 4)
INPUT_PATTERNS = ("Node{0}.txt", "Node_{0}.txt", "node{0}.txt", "node_{0}.txt")


def find_input(node, input_dir):
    """Finds the input file for a node."""
    for pattern in INPUT_PATTERNS:
        path = os.path.join(input_dir, pattern.format(node))
        if os.path.isfile(path):
            return path
    return None


def write_version_info(output_filename: str = "version_info.txt") -> str:
    """Writes the Python and platform version information."""
    with open(output_filename, "w", encoding="utf-8") as f:
        f.write(f"{sys.version}\n")
        f.write(f"{platform.platform()}\n")
    return output_filename


def analyze_node(node, input_file):
    """Runs filter, parse, and compute for a node."""
    filtered_file = filter(input_file)
    packets = parse(filtered_file)
    return compute(packets, node=node)


def main(input_dir=".", output_filename="project_2_output.csv"):
    """Runs the analysis for all nodes."""
    all_rows = []
    for node in NODES:
        input_file = find_input(node, input_dir)
        if input_file is None:
            print(f"Could not find the text file for node {node} in {input_dir}")
            return 1
        print(f"Node {node}: {input_file}")
        all_rows.extend(analyze_node(node, input_file))

    output_file = write_csv(all_rows, output_filename)
    print(f"Wrote {output_file}")
    print(f"Wrote {write_version_info()}")
    return 0


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="Packet Capture Analysis tool for ICMP echo traffic."
    )
    parser.add_argument(
        "--input-dir",
        default=".",
        help="Folder containing Node1.txt - Node4.txt (default: current folder)",
    )
    parser.add_argument(
        "--output",
        default="project_2_output.csv",
        help="Metrics CSV to write (default: project_2_output.csv)",
    )
    args = parser.parse_args()
    sys.exit(main(args.input_dir, args.output))
