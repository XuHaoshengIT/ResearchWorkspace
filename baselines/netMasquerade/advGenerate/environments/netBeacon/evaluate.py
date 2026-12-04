"""Hard-label/query-counting adapter for a serialized NetBeacon model."""

from targetDetectors.netBeacon import load_model


class NetBeaconEvaluator:
    def __init__(self, model_path):
        self.model = load_model(model_path)
        self.query_count = 0

    def evaluate(self, ipd, size):
        """Return 1 for malicious and 0 for benign."""
        self.query_count += 1
        return self.model.predict((ipd, size))

    def reset_query_count(self):
        self.query_count = 0
