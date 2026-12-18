"""Shared validation patterns for read-only kernel tooling."""
import re

SAFE_MODULE_NAME = re.compile(r"^[A-Za-z0-9_+.-]{1,128}$")
