#!/usr/bin/env python3
"""Download the external checkers the rule evaluation is compared with, at fixed versions.

  fetch_baselines.py <dir>

Writes <dir>/baselines.json, which run_rule_cases.py --baselines <dir> reads. Linux x86-64 only.
The SHA-256 values are those of the release files as downloaded on 2026-11-17; a file that differs is
refused. ntia-conformance-checker is installed from PyPI into its own virtual environment.
"""
import hashlib
import json
import os
import subprocess
import sys
import tarfile
import urllib.request

RELEASES = {
    "sbomqs": {
        "version": "2.1.3",
        "url": "https://github.com/interlynk-io/sbomqs/releases/download/v2.1.3/sbomqs_2.1.3_Linux_x86_64.tar.gz",
        "sha256": "c96f07a6a27314c1c268af141af04f1c1b49e61400d7058f6419ca4f7f3bdd6b", "member": "sbomqs"},
    "cyclonedx-cli": {
        "version": "0.33.1",
        "url": "https://github.com/CycloneDX/cyclonedx-cli/releases/download/v0.33.1/cyclonedx-linux-x64",
        "sha256": "bfc8b2538da86fe239bc53658bbb63c1c8c510a293c1e6891aa5bea5d3c58746", "member": None},
    "sbom-utility": {
        "version": "0.18.1",
        "url": "https://github.com/CycloneDX/sbom-utility/releases/download/v0.18.1/"
               "sbom-utility-v0.18.1-linux-amd64.tar.gz",
        "sha256": "edd57fec457d427a23693cd43642bee1ad336ea6381e755d052f511047f2c30b", "member": "sbom-utility"},
}
NTIA_CHECKER = "6.0.0"


def fetch(name, spec, dest):
    target = os.path.join(dest, name)
    binary = os.path.join(target, spec["member"] or name)
    if os.path.exists(binary):
        return binary
    os.makedirs(target, exist_ok=True)
    download = os.path.join(target, os.path.basename(spec["url"]) + ".download")
    with urllib.request.urlopen(spec["url"], timeout=300) as r, open(download, "wb") as fh:
        digest = hashlib.sha256()
        for chunk in iter(lambda: r.read(1 << 20), b""):
            digest.update(chunk)
            fh.write(chunk)
    if digest.hexdigest() != spec["sha256"]:
        os.unlink(download)
        raise SystemExit(f"{name}: SHA-256 {digest.hexdigest()} differs from the recorded {spec['sha256']}")
    if spec["member"]:
        with tarfile.open(download) as tar:
            member = next(m for m in tar.getmembers() if os.path.basename(m.name) == spec["member"] and m.isfile())
            with tar.extractfile(member) as src, open(binary, "wb") as out:
                out.write(src.read())
        os.unlink(download)
    else:
        os.replace(download, binary)
    os.chmod(binary, 0o755)
    return binary


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    if sys.platform != "linux" or os.uname().machine != "x86_64":
        raise SystemExit("fetch_baselines.py: the pinned release files are for Linux x86-64")
    dest = os.path.abspath(sys.argv[1])
    os.makedirs(dest, exist_ok=True)
    out = {}
    for name, spec in RELEASES.items():
        out[name] = {"version": spec["version"], "binary": fetch(name, spec, dest), "source": spec["url"],
                     "sha256": spec["sha256"]}
        print(f"{name} {spec['version']}: {out[name]['binary']}")
    venv = os.path.join(dest, "ntia-checker")
    binary = os.path.join(venv, "bin", "ntia-checker")
    if not os.path.exists(binary):
        subprocess.run([sys.executable, "-m", "venv", venv], check=True)
        subprocess.run([os.path.join(venv, "bin", "python"), "-m", "pip", "install", "--quiet",
                        f"ntia-conformance-checker=={NTIA_CHECKER}"], check=True)
    out["ntia-checker"] = {"version": NTIA_CHECKER, "binary": binary,
                           "source": f"PyPI ntia-conformance-checker=={NTIA_CHECKER}", "sha256": None}
    print(f"ntia-checker {NTIA_CHECKER}: {binary}")
    with open(os.path.join(dest, "baselines.json"), "w", encoding="utf8") as fh:
        json.dump(out, fh, indent=2)
        fh.write("\n")


if __name__ == "__main__":
    main()
