"""Deterministically split benign and malicious flow pickles."""

import argparse
from pathlib import Path
import pickle
import random


def load_flows(path):
    with open(path, "rb") as handle:
        flows = pickle.load(handle)
    if not isinstance(flows, list):
        raise TypeError("{} does not contain list[Flow]".format(path))
    return flows


def split(flows, train_ratio, rng):
    flows = list(flows)
    rng.shuffle(flows)
    if len(flows) < 2:
        raise ValueError("at least two flows are required for a train/test split")
    boundary = min(len(flows) - 1, max(1, round(len(flows) * train_ratio)))
    return flows[:boundary], flows[boundary:]


def dump(path, flows):
    with open(path, "wb") as handle:
        pickle.dump(flows, handle, protocol=4)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--benign", required=True)
    parser.add_argument("--malicious", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--train-ratio", type=float, default=0.8)
    parser.add_argument("--seed", type=int, default=512)
    args = parser.parse_args(argv)
    if not 0 < args.train_ratio < 1:
        parser.error("--train-ratio must be between zero and one")

    output_dir = Path(args.out)
    output_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(args.seed)
    for name, source in (("benign", args.benign), ("malicious", args.malicious)):
        train, test = split(load_flows(source), args.train_ratio, rng)
        dump(output_dir / (name + "_train.pkl"), train)
        dump(output_dir / (name + "_test.pkl"), test)
        print("{}: {} train, {} test flows".format(name, len(train), len(test)))


if __name__ == "__main__":
    main()
