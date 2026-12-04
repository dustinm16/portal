"""Where the second interpreter for the TLS tests lives (CPython on a newer OpenSSL, the "rig"). Not a test.

The folder comes from the environment variable PORTAL_PQ_RIG, default ~/pq-rig. The tests that use it SKIP cleanly
when it is absent (a CI runner), so no shipped test names a particular home directory.
"""
import os
from pathlib import Path

RIG_HOME = os.environ.get("PORTAL_PQ_RIG") or str(Path.home() / "pq-rig")
RIG_PY = os.path.join(RIG_HOME, "python", "bin", "python3")
RIG_LIB = os.path.join(RIG_HOME, "openssl", "lib")
RIG_OPENSSL = os.path.join(RIG_HOME, "openssl", "bin", "openssl")


def rig_present() -> bool:
    return os.path.exists(RIG_PY)
