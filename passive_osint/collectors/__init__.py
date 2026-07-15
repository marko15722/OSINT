"""Passive data collectors.

Every collector in this package is strictly passive: it only reads
already-indexed public data (certificate transparency logs, public DNS
records, or read-only search/report endpoints on Shodan / Censys /
VirusTotal). None of these collectors perform port scanning, live
rescans, brute forcing, crawling, fuzzing, or any form of active
probing against a target's infrastructure.
"""
