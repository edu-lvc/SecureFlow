"""Firewall configuration support: one neutral model, one adapter per vendor."""

from .registry import VENDORS, detect_vendor, load_firewall

__all__ = ["VENDORS", "detect_vendor", "load_firewall"]
