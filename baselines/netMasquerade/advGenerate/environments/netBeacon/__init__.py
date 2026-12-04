"""Adapter between the attack environment and the workspace NetBeacon model."""

from .evaluate import NetBeaconEvaluator
from targetDetectors.netBeacon.netbeacon import NetBeacon

__all__ = ["NetBeacon", "NetBeaconEvaluator"]
