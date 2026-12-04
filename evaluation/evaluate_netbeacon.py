"""Evaluate a trusted fixed NetBeacon bundle on its original labeled test split."""

import argparse
from contextlib import redirect_stdout
import io
import json
from pathlib import Path

from sklearn.metrics import confusion_matrix
import yaml

from datasets.flows import read_flow_pkl
from targetDetectors.netBeacon import load_model
from targetDetectors.netBeacon.train import NetBeaconTrainer, _labeled


ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path,
                        default=ROOT / "targetDetectors/netBeacon/models/fuzzing")
    args = parser.parse_args()
    config = yaml.safe_load((args.bundle / "config.yaml").read_text())
    model = load_model(args.bundle / "model.pkl")
    samples = []
    for name, label in (("benign_test", 0), ("malicious_test", 1)):
        samples.extend(_labeled(read_flow_pkl(ROOT / config["data"][name]), label))
    with redirect_stdout(io.StringIO()):
        metrics = NetBeaconTrainer(model, [], samples).evaluate()
    tn, fp, fn, tp = map(int, confusion_matrix(
        [s[2] for s in samples], [model.predict(s) for s in samples],
        labels=[0, 1]).ravel())
    metrics.update(tn=tn, fp=fp, fn=fn, tp=tp,
                   precision=tp / (tp + fp) if tp + fp else 0.0,
                   recall=tp / (tp + fn), fpr=fp / (tn + fp))
    print(json.dumps(metrics, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
