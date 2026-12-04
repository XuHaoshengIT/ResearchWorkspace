"""Print basic statistics for the shared Fuzzing flow splits."""

import argparse
from pathlib import Path
from statistics import mean

from datasets.flows import feature_extract, read_flow_pkl, valid_flows


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DATASET = ROOT / "datasets/fuzzing"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset", nargs="?", type=Path, default=DEFAULT_DATASET)
    args = parser.parse_args(argv)
    for filename in ("benign_train.pkl", "benign_test.pkl",
                     "malicious_train.pkl", "malicious_test.pkl"):
        flows = read_flow_pkl(args.dataset / filename)
        valid = valid_flows(flows)
        lengths = [len(flow.timestp) for flow in valid]
        print("\n=== {} ===".format(filename))
        print("原始样本数:", len(flows))
        print("有效样本数:", len(valid))
        print("无效样本数:", len(flows) - len(valid))
        if not valid:
            continue
        print("最短流包数:", min(lengths))
        print("最长流包数:", max(lengths))
        print("平均流包数:", mean(lengths))
        ipds, sizes = feature_extract(valid[:1])
        print("第1条流 IPD:", ipds[0][:5])
        print("第1条流包长:", sizes[0][:5])


if __name__ == "__main__":
    main()
