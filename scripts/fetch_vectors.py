#!/usr/bin/env python3
"""Download the pinned NIST ACVP and Wycheproof vectors used by the test suite.

    python3 scripts/fetch_vectors.py [dir]     # default: $PQC_VECTORS_DIR or ~/.cache/pqc-vectors
"""
import hashlib
import os
import pathlib
import re
import sys
import urllib.request

ACVP = "usnistgov/ACVP-Server/975de31eb83d87039ec88934fdc47d8c312b892d"  # v1.1.0.43
WYCHEPROOF = "C2SP/wycheproof/c0cfeee0654850a5f407628a00381e6e685227cd"
WYCHEPROOF_SHA256 = {
    "mlkem_768_test": "c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90",
    "mldsa_65_verify_test": "1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034",
}


def fetch(source, dest, sha256):
    with urllib.request.urlopen("https://raw.githubusercontent.com/" + source, timeout=300) as r:
        data = r.read()
    actual = hashlib.sha256(data).hexdigest()
    if actual != sha256:
        sys.exit("checksum mismatch for %s: expected %s, got %s" % (source, sha256, actual))
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    print("ok", dest)


def main():
    default = os.environ.get("PQC_VECTORS_DIR", "~/.cache/pqc-vectors")
    root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else default).expanduser()
    pins = (pathlib.Path(__file__).parent.parent / "src/pqblocks_acvp/vectors.py").read_text(encoding="utf-8")
    acvp = re.findall(r'"acvp:([^":]+)": "([0-9a-f]{64})"', pins)
    assert acvp, "no pinned ACVP checksums found"
    for name, sha in acvp:
        path = "gen-val/json-files/%s/internalProjection.json" % name
        fetch("%s/%s" % (ACVP, path), root / "ACVP-Server" / path, sha)
    for name, sha in WYCHEPROOF_SHA256.items():
        path = "testvectors_v1/%s.json" % name
        fetch("%s/%s" % (WYCHEPROOF, path), root / "wycheproof" / path, sha)


if __name__ == "__main__":
    main()
