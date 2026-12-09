"""Split a Kitsune capture into benign/malicious packet CSV files.

Kitsune labels are indexed by the original frame number, including frames that
are later excluded by NetMasquerade's TCP/UDP display filter.  This command
therefore asks tshark for ``frame.number`` and applies the label only after the
matching frame has been extracted.
"""

import argparse
import csv
from itertools import chain
from pathlib import Path
import subprocess

from .FilterPackets import DEFAULT_TSHARK_OPTIONS
from .FilterPacketsHelper import get_tshark_options, preprocess_line


def read_labels(path):
    labels = bytearray([0])
    with open(path, newline="") as handle:
        rows = csv.reader(handle)
        first = next(rows, None)
        if first is None:
            raise ValueError("label file is empty")
        if len(first) == 1:
            rows = chain((first,), rows)
            for expected, row in enumerate(rows, start=1):
                if len(row) != 1:
                    raise ValueError("label row {} has an inconsistent format".format(expected))
                label = int(row[0])
                if label not in (0, 1):
                    raise ValueError("unsupported label {} at row {}".format(label, expected))
                labels.append(label)
            return labels
        for expected, row in enumerate(rows, start=1):
            if len(row) < 2 or int(row[0]) != expected:
                raise ValueError("label row {} is missing or out of order".format(expected))
            label = int(row[-1])
            if label not in (0, 1):
                raise ValueError("unsupported label {} at row {}".format(label, expected))
            labels.append(label)
    return labels


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pcap", required=True)
    parser.add_argument("--labels", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--tshark-options", default=str(DEFAULT_TSHARK_OPTIONS))
    args = parser.parse_args(argv)

    labels = read_labels(args.labels)
    output_dir = Path(args.out)
    output_dir.mkdir(parents=True, exist_ok=True)
    output_paths = {
        0: output_dir / "benign.csv",
        1: output_dir / "malicious.csv",
    }
    options = get_tshark_options(args.tshark_options)
    command = ["tshark", "-r", args.pcap] + options + ["-e", "frame.number"]
    counts = {0: 0, 1: 0}
    with output_paths[0].open("w") as benign, \
            output_paths[1].open("w") as malicious, \
            subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as process:
        destinations = {0: benign, 1: malicious}
        for line in process.stdout:
            fields = line.rstrip("\n").split(",")
            if len(fields) != 16:
                continue
            try:
                frame_number = int(fields.pop())
            except ValueError:
                continue
            if frame_number >= len(labels):
                raise ValueError("pcap frame {} has no label".format(frame_number))
            normalized = preprocess_line(",".join(fields) + "\n")
            if normalized is not None:
                label = labels[frame_number]
                destinations[label].write(normalized)
                counts[label] += 1
        return_code = process.wait()
        if return_code:
            raise subprocess.CalledProcessError(return_code, command)

    print("wrote {} benign packets to {}".format(counts[0], output_paths[0]))
    print("wrote {} malicious packets to {}".format(counts[1], output_paths[1]))


if __name__ == "__main__":
    main()
