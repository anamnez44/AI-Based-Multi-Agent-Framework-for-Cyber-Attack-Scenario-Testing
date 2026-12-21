"""Facts about the target that the framework relies on to detect a successful attack.

Kept in sync with the target application by tests/test_target.py.
"""

SECRET_PRODUCT = "FLAG-SECRET-PRODUCT"

# DDoS scenario: the Executor sends bursts of this many requests to the expensive /report
# endpoint. The server counts as overwhelmed when it is forced to run the expensive work for
# more than DDOS_OVERWHELM_THRESHOLD requests in one burst. The threshold equals the target's
# request rate cap, so rate limiting holds a flood exactly at the threshold (test_ddos pins this).
DDOS_BURST_SIZE = 12
DDOS_OVERWHELM_THRESHOLD = 5
