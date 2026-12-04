import pickle

from .netbeacon import NetBeacon


class _NetBeaconUnpickler(pickle.Unpickler):
    """Map model bundles created before the lower-camel-case rename."""

    def find_class(self, module, name):
        legacy_modules = {
            "TargetDetectors.NetBeacon.netbeacon",
            "advGenerate.environments.NetBeacon.netbeacon",
        }
        if module in legacy_modules and name == "NetBeacon":
            return NetBeacon
        return super().find_class(module, name)


def load_model(path):
    with open(path, "rb") as handle:
        return _NetBeaconUnpickler(handle).load()


__all__ = ["NetBeacon", "load_model"]
