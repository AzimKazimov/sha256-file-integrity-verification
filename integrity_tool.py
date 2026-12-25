#!/usr/bin/env python3
"""
SHA-256 File Integrity Verification Tool (Course project, Topic 11)

Two modes (see Algorithm 1 and 2 in the Proposed Method section):
  generate : hash every file and save a trusted baseline (JSON)
  verify   : re-hash every file and compare with the baseline

Example:
  python integrity_tool.py generate my_folder -o baseline.json
  python integrity_tool.py verify   my_folder -b baseline.json
Only the Python standard library is used.
"""
import argparse
import hashlib
import json
import os
import sys

DEFAULT_CHUNK = 1024 * 1024  # 1 MiB, tuned later in the sensitivity experiment


def stream_hash(path, chunk=DEFAULT_CHUNK, algo="sha256"):
    """Algorithm 1: hash a file in chunks. Returns hex digest, or None if unreadable."""
    try:
        h = hashlib.new(algo)
        with open(path, "rb") as f:
            while True:
                block = f.read(chunk)
                if not block:
                    break
                h.update(block)
        return h.hexdigest()
    except OSError:
        return None


def whole_file_hash(path, algo="sha256"):
    """Reads the entire file into memory first (used only as an ablation / reference)."""
    with open(path, "rb") as f:
        data = f.read()
    return hashlib.new(algo, data).hexdigest()


def scan(root):
    """Return a sorted list of all file paths under root (or [root] if it is a file)."""
    if os.path.isfile(root):
        return [root]
    paths = []
    for folder, _, files in os.walk(root):
        for name in files:
            paths.append(os.path.join(folder, name))
    return sorted(paths)


def generate(paths, algo="sha256", chunk=DEFAULT_CHUNK):
    """Algorithm 2, generate mode: build the baseline dictionary."""
    baseline = {"algorithm": algo, "files": {}}
    for p in paths:
        digest = stream_hash(p, chunk, algo)
        if digest is not None:
            baseline["files"][p] = {"digest": digest, "size": os.path.getsize(p)}
    return baseline


def verify(baseline, paths, chunk=DEFAULT_CHUNK):
    """Algorithm 2, verify mode: returns {path: intact|modified|new|missing|error}."""
    algo = baseline["algorithm"]
    present = set(paths)
    status = {}
    for p in paths:
        if p not in baseline["files"]:
            status[p] = "new"
            continue
        digest = stream_hash(p, chunk, algo)
        if digest is None:
            status[p] = "error"
        elif digest == baseline["files"][p]["digest"]:
            status[p] = "intact"
        else:
            status[p] = "modified"
    for p in baseline["files"]:
        if p not in present:
            status[p] = "missing"
    return status


def main():
    ap = argparse.ArgumentParser(description="SHA-256 file integrity checker")
    ap.add_argument("mode", choices=["generate", "verify"])
    ap.add_argument("target", help="file or folder to protect / check")
    ap.add_argument("-o", "--output", default="baseline.json", help="baseline file to write (generate)")
    ap.add_argument("-b", "--baseline", default="baseline.json", help="baseline file to read (verify)")
    ap.add_argument("-a", "--algo", default="sha256", choices=["sha256", "sha3_256", "sha1", "md5"])
    ap.add_argument("-c", "--chunk", type=int, default=DEFAULT_CHUNK, help="chunk size in bytes")
    args = ap.parse_args()

    paths = scan(args.target)
    if args.mode == "generate":
        base = generate(paths, args.algo, args.chunk)
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(base, f, indent=2)
        print(f"Baseline saved: {len(base['files'])} files -> {args.output}")
    else:
        with open(args.baseline, encoding="utf-8") as f:
            base = json.load(f)
        status = verify(base, paths, args.chunk)
        for p in sorted(status):
            print(f"{status[p]:9s} {p}")
        bad = [s for s in status.values() if s != "intact"]
        print(f"\n{len(status) - len(bad)} intact, {len(bad)} need attention")
        sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
