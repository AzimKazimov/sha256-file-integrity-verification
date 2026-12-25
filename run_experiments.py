#!/usr/bin/env python3
"""
Experiment harness for the SHA-256 file integrity project (Topic 11).

Run it on YOUR computer so the numbers in the report are really yours:
    pip install numpy matplotlib scipy
    python run_experiments.py              # full run (sizes up to 1 GB, 10 runs, ~10-20 min)
    python run_experiments.py --quick      # small test run (about 1 minute) to check that it works

Output (folder results/): results.json, summary.txt, env.json and fig1..fig8 (PNG).
Nothing here is invented: every number comes from measurements made by this script.
"""
import argparse, gc, hashlib, json, math, os, platform, random, shutil, statistics
import subprocess, sys, tempfile, time, tracemalloc

import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

try:
    from scipy import stats as sps
except ImportError:  # p-values will be skipped
    sps = None

import integrity_tool as it

MiB = 1024 * 1024
ALGOS = ["md5", "sha1", "sha256", "sha3_256"]
LABEL = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", "sha3_256": "SHA3-256"}
CONTENT_OPS = ["char_edit", "bit_flip", "swap", "truncate", "append"]
TCRIT = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262,
         10: 2.228, 14: 2.145, 19: 2.093, 29: 2.045}


# ----------------------------------------------------------------------------- helpers
def mean_sd(x):
    x = list(x)
    return statistics.mean(x), (statistics.stdev(x) if len(x) > 1 else 0.0)


def ci95(x):
    x = list(x); n = len(x); m, s = mean_sd(x)
    if n < 2:
        return m, m
    t = sps.t.ppf(0.975, n - 1) if sps else TCRIT.get(n - 1, 1.96)
    h = t * s / math.sqrt(n)
    return m - h, m + h


def rate(num, den):
    return 100.0 * num / den if den else float("nan")


def miss_upper95(misses, n):
    """One-sided 95% upper bound on the miss probability (exact when misses == 0)."""
    if n == 0:
        return float("nan")
    if misses == 0:
        return 1 - 0.05 ** (1 / n)
    if sps:
        return float(sps.beta.ppf(0.95, misses + 1, n - misses))
    return (misses + 3) / n


def system_info():
    info = {"platform": platform.platform(), "python": sys.version.split()[0],
            "processor": platform.processor() or platform.machine(), "cpu_count": os.cpu_count(),
            "hashlib_openssl": getattr(hashlib, "_hashlib", None) is not None}
    try:
        import psutil
        info["ram_gb"] = round(psutil.virtual_memory().total / 1024 ** 3, 1)
    except Exception:
        try:
            with open("/proc/meminfo") as f:
                info["ram_gb"] = round(int(f.readline().split()[1]) / 1024 ** 2, 1)
        except Exception:
            info["ram_gb"] = "unknown (fill in by hand)"
    info["disk_type"] = "unknown (fill in by hand: SSD / HDD / NVMe)"
    return info


def external_sha256(path):
    """Digest from an independent tool: sha256sum, then openssl, then certutil (Windows)."""
    attempts = [(["sha256sum", path], "sha256sum"),
                (["openssl", "dgst", "-sha256", path], "OpenSSL"),
                (["certutil", "-hashfile", path, "SHA256"], "certutil")]
    for cmd, name in attempts:
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
            if out.returncode != 0:
                continue
            txt = out.stdout.strip()
            if name == "sha256sum":
                return txt.split()[0].lower(), name
            if name == "OpenSSL":
                return txt.split("= ")[-1].strip().lower(), name
            return txt.splitlines()[1].replace(" ", "").lower(), name
        except (FileNotFoundError, subprocess.TimeoutExpired, IndexError):
            continue
    return None, None


def make_blob_file(path, size_mb, seed):
    """Write a file of size_mb MiB made of random 1 MiB blocks (speed of hashing does not depend on content)."""
    rng = random.Random(seed)
    blocks = [rng.randbytes(MiB) for _ in range(4)]
    with open(path, "wb") as f:
        for i in range(size_mb):
            f.write(blocks[i % 4])


def gen_content(kind, size, rng):
    if kind == "binary":
        return rng.randbytes(size)
    if kind == "text":
        words = ["secure", "hash", "file", "network", "integrity", "key", "packet", "digest", "block",
                 "cipher", "student", "course", "lab", "report", "python", "server", "client", "token"]
        out, n = [], 0
        while n < size:
            line = " ".join(rng.choice(words) for _ in range(rng.randint(5, 14))) + "\n"
            out.append(line); n += len(line)
        return "".join(out).encode()[:size]
    # structured (CSV-like records)
    rows, n, i = [], 0, 0
    while n < size:
        row = f"{i},{rng.randint(0, 10**6)},user{rng.randint(1, 500)},{rng.random():.6f}\n"
        rows.append(row); n += len(row); i += 1
    return "".join(rows).encode()[:size]


def make_corpus(folder, seed, files_per_type):
    rng = random.Random(seed)
    os.makedirs(folder, exist_ok=True)
    paths = []
    for kind in ("text", "binary", "structured"):
        for i in range(files_per_type):
            p = os.path.join(folder, f"{kind}_{i:03d}.dat")
            with open(p, "wb") as f:
                f.write(gen_content(kind, rng.randint(16 * 1024, 256 * 1024), rng))
            paths.append((kind, p))
    return paths


def tamper(data, op, rng):
    b = bytearray(data)
    if op == "char_edit":
        pos = rng.randrange(len(b)); b[pos] = (b[pos] + rng.randint(1, 255)) % 256
    elif op == "bit_flip":
        b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
    elif op == "swap":
        for _ in range(200):
            i, j = rng.randrange(len(b)), rng.randrange(len(b))
            if b[i] != b[j]:
                b[i], b[j] = b[j], b[i]; break
        else:
            b[0] ^= 1
    elif op == "truncate":
        k = rng.randint(1, min(1024, len(b) - 1)); b = b[:-k]
    elif op == "append":
        b.append(rng.randrange(256))
    return bytes(b)


def peak_mem(fn):
    gc.collect(); tracemalloc.start()
    fn()
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    return peak


def time_it(fn, runs, warm=True):
    if warm:
        fn()
    out = []
    for _ in range(runs):
        t = time.perf_counter(); fn(); out.append(time.perf_counter() - t)
    return out


# ----------------------------------------------------------------------------- experiments
def exp_known_answers():
    kats = {b"": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            b"abc": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}
    ok = 0
    with tempfile.TemporaryDirectory() as d:
        for i, (msg, expected) in enumerate(kats.items()):
            p = os.path.join(d, f"kat{i}"); open(p, "wb").write(msg)
            ok += it.stream_hash(p, 4096, "sha256") == expected
    return {"passed": ok, "total": len(kats)}


def exp_tamper(work, seed, files_per_type, reps, chunk):
    rng = random.Random(seed)
    corpus = make_corpus(os.path.join(work, "corpus"), seed, files_per_type)
    case = os.path.join(work, "case.dat")
    cases = []  # each: dict(kind, op, positive, flagged{method})
    for kind, p in corpus:
        orig = open(p, "rb").read()
        st = os.stat(p)
        base = {a: it.stream_hash(p, chunk, a) for a in ("md5", "sha1", "sha256")}
        size0, mt0, at0 = st.st_size, st.st_mtime_ns, st.st_atime_ns

        def judge(kind, op, positive):
            s = os.stat(case)
            flagged = {"naive": (s.st_size != size0) or (s.st_mtime_ns != mt0)}
            for a in ("md5", "sha1", "sha256"):
                flagged[a] = it.stream_hash(case, chunk, a) != base[a]
            cases.append({"kind": kind, "op": op, "positive": positive, "flagged": flagged})

        for op in CONTENT_OPS:
            for _ in range(reps):
                open(case, "wb").write(tamper(orig, op, rng))
                os.utime(case, ns=(at0, mt0))      # stealthy attacker restores the old timestamp
                judge(kind, op, True)
        for _ in range(reps):                       # control 1: unchanged copy
            open(case, "wb").write(orig); os.utime(case, ns=(at0, mt0))
            judge(kind, "unchanged", False)
        for _ in range(reps):                       # control 2: only the timestamp changes
            open(case, "wb").write(orig); os.utime(case, ns=(at0, mt0 + 3_600 * 10 ** 9))
            judge(kind, "touched", False)
    return cases


def confusion(cases, method):
    tp = sum(c["positive"] and c["flagged"][method] for c in cases)
    fn = sum(c["positive"] and not c["flagged"][method] for c in cases)
    fp = sum((not c["positive"]) and c["flagged"][method] for c in cases)
    tn = sum((not c["positive"]) and not c["flagged"][method] for c in cases)
    prec = tp / (tp + fp) if tp + fp else float("nan")
    rec = tp / (tp + fn) if tp + fn else float("nan")
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) > 0 else float("nan")
    return {"TP": tp, "FN": fn, "FP": fp, "TN": tn, "recall": rec, "FPR": fp / (fp + tn) if fp + tn else float("nan"),
            "precision": prec, "F1": f1, "accuracy": (tp + tn) / len(cases),
            "miss_upper95": miss_upper95(fn, tp + fn)}


def exp_structural(work, seed, trials, chunk):
    rng = random.Random(seed + 7)
    correct = {"delete": 0, "add": 0, "rename": 0}
    for t in range(trials):
        d = os.path.join(work, f"struct{t}"); os.makedirs(d)
        for i in range(10):
            open(os.path.join(d, f"f{i}.dat"), "wb").write(rng.randbytes(2048))
        base = it.generate(it.scan(d), "sha256", chunk)
        victim = os.path.join(d, f"f{rng.randrange(10)}.dat")
        os.remove(victim)
        correct["delete"] += it.verify(base, it.scan(d), chunk).get(victim) == "missing"
        open(victim, "wb").write(rng.randbytes(2048))      # restore for next case
        newp = os.path.join(d, "extra.dat"); open(newp, "wb").write(b"x")
        correct["add"] += it.verify(base, it.scan(d), chunk).get(newp) == "new"
        os.remove(newp)
        renamed = victim + ".renamed"; os.rename(victim, renamed)
        st = it.verify(base, it.scan(d), chunk)
        correct["rename"] += (st.get(victim) == "missing" and st.get(renamed) == "new")
    return {"trials": trials, "correct": correct}


def exp_edge_cases(work, chunk):
    res = {}
    p = os.path.join(work, "empty.dat"); open(p, "wb").write(b"")
    res["empty file hashed correctly"] = it.stream_hash(p, chunk) == hashlib.sha256(b"").hexdigest()
    q = os.path.join(work, "locked.dat"); open(q, "wb").write(b"secret")
    try:
        os.chmod(q, 0)
        try:
            open(q, "rb").close(); res["unreadable file reported as error"] = "skipped (cannot block reads on this system)"
        except OSError:
            res["unreadable file reported as error"] = it.stream_hash(q, chunk) is None
    finally:
        os.chmod(q, 0o600)
    return res


def exp_avalanche(seed, trials=256):
    rng = random.Random(seed + 99)
    dist = {a: [] for a in ("md5", "sha1", "sha256")}
    bits = {"md5": 128, "sha1": 160, "sha256": 256}
    for _ in range(trials):
        msg = bytearray(rng.randbytes(4096)); alt = bytearray(msg)
        alt[rng.randrange(len(alt))] ^= 1 << rng.randrange(8)
        for a in dist:
            d = int(hashlib.new(a, bytes(msg)).hexdigest(), 16) ^ int(hashlib.new(a, bytes(alt)).hexdigest(), 16)
            dist[a].append(bin(d).count("1") / bits[a])
    return dist


def exp_timing(work, sizes, runs, chunk, seed):
    out = {"sizes": sizes, "runs": runs, "times": {a: {} for a in ALGOS}, "external": {}, "correct": []}
    ext_name = None
    for s in sizes:
        p = os.path.join(work, f"blob_{s}.bin"); make_blob_file(p, s, seed + s)
        for a in ALGOS:
            out["times"][a][s] = time_it(lambda a=a: it.stream_hash(p, chunk, a), runs)
        d_ext, ext_name = external_sha256(p)
        if d_ext:
            t = []
            for _ in range(runs):
                t0 = time.perf_counter(); external_sha256(p); t.append(time.perf_counter() - t0)
            out["external"][s] = t
            out["correct"].append(it.stream_hash(p, chunk) == d_ext)
        os.remove(p)
    out["external_tool"] = ext_name
    return out


def exp_chunk_sweep(work, size_mb, runs, seed):
    chunks = [4 * 1024, 16 * 1024, 64 * 1024, 256 * 1024, MiB, 4 * MiB, 16 * MiB, 64 * MiB]
    p = os.path.join(work, "tuning.bin"); make_blob_file(p, size_mb, seed + 12345)   # tuning file != test files
    res = {c: time_it(lambda c=c: it.stream_hash(p, c, "sha256"), runs) for c in chunks}
    os.remove(p)
    best = min(statistics.mean(v) for v in res.values())
    chosen = min(c for c, v in res.items() if statistics.mean(v) <= 1.05 * best)   # smallest chunk within 5% of best
    return {"size_mb": size_mb, "times": res, "chosen": chosen}


def exp_memory(work, sizes, chunk, seed):
    res = {"sizes": sizes, "chunked": {}, "whole": {}}
    for s in sizes:
        p = os.path.join(work, f"mem_{s}.bin"); make_blob_file(p, s, seed + s)
        res["chunked"][s] = peak_mem(lambda: it.stream_hash(p, chunk, "sha256"))
        res["whole"][s] = peak_mem(lambda: it.whole_file_hash(p, "sha256"))
        os.remove(p)
    return res


def exp_files_scaling(work, counts, runs, chunk, seed):
    rng = random.Random(seed + 5)
    res = {"counts": counts, "times": {}}
    for k in counts:
        d = os.path.join(work, f"many_{k}"); os.makedirs(d)
        for i in range(k):
            open(os.path.join(d, f"f{i:05d}.dat"), "wb").write(rng.randbytes(4096))
        paths = it.scan(d); base = it.generate(paths, "sha256", chunk)
        res["times"][k] = time_it(lambda: it.verify(base, it.scan(d), chunk), runs)
        shutil.rmtree(d)
    return res


# ----------------------------------------------------------------------------- figures
def save(fig, out, name):
    fig.tight_layout(); fig.savefig(os.path.join(out, name), dpi=200); plt.close(fig)


def make_figures(R, out):
    # Fig 1 confusion matrix (SHA-256 tool)
    c = R["detection"]["sha256"]
    m = np.array([[c["TP"], c["FN"]], [c["FP"], c["TN"]]])
    fig, ax = plt.subplots(figsize=(4.4, 4))
    ax.imshow(m, cmap="Blues")
    for i in range(2):
        for j in range(2):
            ax.text(j, i, int(m[i, j]), ha="center", va="center", fontsize=14,
                    color="white" if m[i, j] > m.max() / 2 else "black")
    ax.set_xticks([0, 1], ["Flagged", "Not flagged"]); ax.set_yticks([0, 1], ["Modified", "Unchanged"])
    ax.set_xlabel("Tool output"); ax.set_ylabel("Actual state"); ax.set_title("SHA-256 tool")
    save(fig, out, "fig1_confusion_matrix.png")
    # Fig 2 avalanche
    d = np.array(R["avalanche"]["sha256"]) * 256
    fig, ax = plt.subplots(figsize=(5.6, 3.6))
    ax.hist(d, bins=range(int(d.min()) - 1, int(d.max()) + 3), color="#1F3A5F")
    ax.axvline(128, color="tab:red", ls="--", label="ideal (128 bits)")
    ax.set_xlabel("Number of differing digest bits (out of 256)"); ax.set_ylabel("Number of trials"); ax.legend()
    save(fig, out, "fig2_avalanche.png")
    # Fig 3 memory
    mem = R["memory"]; s = mem["sizes"]
    fig, ax = plt.subplots(figsize=(5.6, 3.8))
    ax.plot(s, [mem["whole"][x] / MiB for x in s], "s-", label="Read whole file")
    ax.plot(s, [mem["chunked"][x] / MiB for x in s], "o-", label="Chunked (proposed)")
    ax.set_xscale("log"); ax.set_yscale("log"); ax.set_xlabel("File size (MiB)"); ax.set_ylabel("Peak Python memory (MiB)")
    ax.grid(True, which="both", alpha=0.3); ax.legend()
    save(fig, out, "fig3_memory_vs_size.png")
    # Fig 4 detection by tamper type
    methods = ["naive", "md5", "sha1", "sha256"]; names = ["Size + timestamp", "MD5", "SHA-1", "SHA-256"]
    fig, ax = plt.subplots(figsize=(7, 3.8)); w = 0.2
    for k, mth in enumerate(methods):
        vals = [R["by_op"][mth][op] for op in CONTENT_OPS]
        ax.bar(np.arange(len(CONTENT_OPS)) + (k - 1.5) * w, vals, w, label=names[k])
    ax.set_xticks(range(len(CONTENT_OPS)), ["1-char edit", "1-bit flip", "byte swap", "truncate", "append"])
    ax.set_ylabel("Detection rate (%)"); ax.set_ylim(0, 125); ax.legend(ncol=4, loc="upper center", fontsize=8)
    save(fig, out, "fig4_detection_by_tamper.png")
    # Fig 5 throughput by algorithm (largest size)
    big = R["timing"]["sizes"][-1]
    ms = [mean_sd([big / t for t in R["timing"]["times"][a][big]]) for a in ALGOS]
    fig, ax = plt.subplots(figsize=(5.6, 3.8))
    ax.bar([LABEL[a] for a in ALGOS], [x[0] for x in ms], yerr=[x[1] for x in ms], capsize=5, color="#1F3A5F")
    ax.set_ylabel(f"Throughput (MiB/s), {big} MiB file"); save(fig, out, "fig5_throughput_by_algorithm.png")
    # Fig 6 chunk size
    cs = R["chunks"]["times"]; xs = sorted(cs)
    ms = [mean_sd(cs[c]) for c in xs]
    fig, ax = plt.subplots(figsize=(5.8, 3.8))
    ax.errorbar([c / 1024 for c in xs], [m[0] for m in ms], yerr=[m[1] for m in ms], fmt="o-", capsize=4)
    ax.set_xscale("log"); ax.set_xlabel("Chunk size (KiB)"); ax.set_ylabel(f"Time to hash {R['chunks']['size_mb']} MiB (s)")
    ax.axvline(R["chunks"]["chosen"] / 1024, color="tab:red", ls="--", label="chosen chunk size"); ax.legend(); ax.grid(True, alpha=0.3)
    save(fig, out, "fig6_chunk_size.png")
    # Fig 7 time vs size
    sizes = R["timing"]["sizes"]
    fig, ax = plt.subplots(figsize=(5.8, 3.9))
    for a in ALGOS:
        m = [mean_sd(R["timing"]["times"][a][s]) for s in sizes]
        ax.errorbar(sizes, [x[0] for x in m], yerr=[x[1] for x in m], fmt="o-", capsize=3, label=LABEL[a])
    if R["timing"]["external"]:
        m = [mean_sd(R["timing"]["external"][s]) for s in sizes]
        ax.plot(sizes, [x[0] for x in m], "k--", label=R["timing"]["external_tool"] + " (SHA-256)")
    ax.set_xscale("log"); ax.set_yscale("log"); ax.set_xlabel("File size (MiB)"); ax.set_ylabel("Hashing time (s)")
    ax.grid(True, which="both", alpha=0.3); ax.legend(fontsize=8)
    save(fig, out, "fig7_time_vs_size.png")
    # Fig 8 number of files
    fs = R["files_scaling"]; ks = fs["counts"]; m = [mean_sd(fs["times"][k]) for k in ks]
    fig, ax = plt.subplots(figsize=(5.6, 3.8))
    ax.errorbar(ks, [x[0] for x in m], yerr=[x[1] for x in m], fmt="o-", capsize=4)
    ax.set_xlabel("Number of files (4 KiB each)"); ax.set_ylabel("Verification time (s)"); ax.grid(True, alpha=0.3)
    save(fig, out, "fig8_scalability_files.png")


# ----------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true", help="small, fast test run")
    ap.add_argument("--out", default="results")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--runs", type=int, default=None)
    ap.add_argument("--max-size-mb", type=int, default=None)
    ap.add_argument("--mem-max-mb", type=int, default=None, help="largest file read fully into RAM for the memory test")
    a = ap.parse_args()

    if a.quick:
        sizes, runs, tune_mb, mem_sizes, counts, fpt, reps, struct = [1, 4, 16, 64], 5, 16, [1, 4, 16, 64], [100, 500], 6, 2, 10
    else:
        sizes, runs, tune_mb, mem_sizes, counts, fpt, reps, struct = [1, 10, 100, 500, 1000], 10, 256, [1, 10, 100, 500], [100, 1000, 5000, 10000], 20, 3, 30
    if a.runs: runs = a.runs
    if a.max_size_mb: sizes = [s for s in sizes if s <= a.max_size_mb]
    if a.mem_max_mb: mem_sizes = [s for s in mem_sizes if s <= a.mem_max_mb]
    os.makedirs(a.out, exist_ok=True)
    work = tempfile.mkdtemp(prefix="sha_exp_")
    print("Working folder:", work)
    R = {"config": {"sizes_mb": sizes, "runs": runs, "seed": a.seed, "quick": a.quick, "files_per_type": fpt,
                    "reps": reps, "tuning_file_mb": tune_mb, "mem_sizes_mb": mem_sizes, "file_counts": counts}}
    R["env"] = system_info(); json.dump(R["env"], open(os.path.join(a.out, "env.json"), "w"), indent=2)
    try:
        print("1/8 known-answer tests..."); R["kat"] = exp_known_answers()
        print("2/8 chunk-size sweep on the tuning file..."); R["chunks"] = exp_chunk_sweep(work, tune_mb, runs, a.seed)
        chunk = R["chunks"]["chosen"]; print("    chosen chunk size:", chunk // 1024, "KiB")
        print("3/8 tamper tests..."); cases = exp_tamper(work, a.seed, fpt, reps, chunk)
        R["n_cases"] = {"tamper": sum(c["positive"] for c in cases), "controls": sum(not c["positive"] for c in cases)}
        R["detection"] = {m: confusion(cases, m) for m in ("naive", "md5", "sha1", "sha256")}
        R["by_op"] = {m: {op: rate(sum(c["flagged"][m] for c in cases if c["op"] == op), sum(c["op"] == op for c in cases))
                          for op in CONTENT_OPS + ["unchanged", "touched"]} for m in ("naive", "md5", "sha1", "sha256")}
        R["by_kind"] = {m: {k: rate(sum(c["flagged"][m] for c in cases if c["kind"] == k and c["positive"]),
                                    sum(c["kind"] == k and c["positive"] for c in cases))
                            for k in ("text", "binary", "structured")} for m in ("naive", "sha256")}
        print("4/8 structural + edge cases..."); R["structural"] = exp_structural(work, a.seed, struct, chunk)
        R["edge"] = exp_edge_cases(work, chunk)
        print("5/8 avalanche..."); R["avalanche"] = exp_avalanche(a.seed)
        print("6/8 timing vs file size (this is the slow part)..."); R["timing"] = exp_timing(work, sizes, runs, chunk, a.seed)
        print("7/8 memory..."); R["memory"] = exp_memory(work, mem_sizes, chunk, a.seed)
        print("8/8 many small files..."); R["files_scaling"] = exp_files_scaling(work, counts, runs, chunk, a.seed)
        # correctness against reference digests of the corpus
        corpus = [os.path.join(work, "corpus", n) for n in sorted(os.listdir(os.path.join(work, "corpus")))]
        ok_hl = ok_ext = n_ext = 0; ext_name = None
        for p in corpus:
            mine = it.stream_hash(p, chunk)
            ok_hl += mine == it.whole_file_hash(p)
            d, nm = external_sha256(p)
            if d:
                n_ext += 1; ok_ext += mine == d; ext_name = nm
        R["correctness"] = {"files": len(corpus), "match_hashlib": ok_hl, "external_tool": ext_name,
                            "external_files": n_ext, "match_external": ok_ext,
                            "large_files_match_external": sum(R["timing"]["correct"]), "large_files": len(R["timing"]["correct"])}
        shutil.rmtree(os.path.join(work, "corpus"), ignore_errors=True)
    finally:
        shutil.rmtree(work, ignore_errors=True)

    # statistics
    big = sizes[-1]; T = R["timing"]["times"]
    S = {"largest_mb": big, "per_algo": {}, "tests": {}}
    for al in ALGOS:
        thr = [big / t for t in T[al][big]]; m, s = mean_sd(thr); lo, hi = ci95(thr)
        tm, ts = mean_sd(T[al][big])
        S["per_algo"][al] = {"time_mean": tm, "time_sd": ts, "thr_mean": m, "thr_sd": s, "thr_ci": [lo, hi]}
    for other in ("md5", "sha1"):
        a_, b_ = T["sha256"][big], T[other][big]
        diff = np.array(a_) - np.array(b_)
        t = {"mean_diff_s": float(diff.mean()), "cohen_dz": float(diff.mean() / diff.std(ddof=1)) if len(diff) > 1 and diff.std(ddof=1) > 0 else float("nan")}
        if sps and len(diff) > 1:
            t["t_p"] = float(sps.ttest_rel(a_, b_).pvalue)
            try: t["wilcoxon_p"] = float(sps.wilcoxon(a_, b_).pvalue)
            except ValueError: t["wilcoxon_p"] = float("nan")
        S["tests"]["sha256_vs_" + other] = t
    xs = np.array(sizes, float); ys = np.array([statistics.mean(T["sha256"][s]) for s in sizes])
    slope, icpt = np.polyfit(xs, ys, 1); pred = slope * xs + icpt
    r2 = 1 - ((ys - pred) ** 2).sum() / ((ys - ys.mean()) ** 2).sum() if len(sizes) > 2 else float("nan")
    S["linear_fit_sha256"] = {"slope_s_per_mib": float(slope), "intercept_s": float(icpt), "r2": float(r2)}
    R["stats"] = S
    json.dump(R, open(os.path.join(a.out, "results.json"), "w"), indent=2, default=float)
    make_figures(R, a.out)
    write_summary(R, os.path.join(a.out, "summary.txt"))
    print(open(os.path.join(a.out, "summary.txt")).read())
    print("\nDone. Figures and tables are in the folder:", a.out)


def write_summary(R, path):
    L = []
    P = L.append
    e = R["env"]; c = R["config"]; d = R["detection"]; S = R["stats"]; big = S["largest_mb"]
    P("=== ENVIRONMENT (Table: hardware and software) ===")
    for k, v in e.items(): P(f"{k}: {v}")
    P(f"\n=== CONFIG ===\nsizes (MiB): {c['sizes_mb']} | runs: {c['runs']} | seed: {c['seed']} | quick mode: {c['quick']}")
    P(f"chosen chunk size: {R['chunks']['chosen'] // 1024} KiB (picked on a separate {c['tuning_file_mb']} MiB tuning file)")
    P(f"tamper cases: {R['n_cases']['tamper']} | control cases: {R['n_cases']['controls']}")
    P("\n=== CORRECTNESS ===")
    P(f"known-answer tests passed: {R['kat']['passed']}/{R['kat']['total']}")
    k = R["correctness"]
    P(f"matches hashlib one-shot: {k['match_hashlib']}/{k['files']} | matches {k['external_tool']}: {k['match_external']}/{k['external_files']} | large files vs {k['external_tool']}: {k['large_files_match_external']}/{k['large_files']}")
    P("\n=== DETECTION (tamper tests vs controls) ===")
    P(f"{'method':18s} {'TP':>5s} {'FN':>5s} {'FP':>5s} {'TN':>5s} {'recall%':>8s} {'FPR%':>7s} {'prec%':>7s} {'F1':>6s} {'acc%':>7s} {'miss95UB%':>10s}")
    for m, nm in (("naive", "size+timestamp"), ("md5", "MD5"), ("sha1", "SHA-1"), ("sha256", "SHA-256")):
        x = d[m]
        P(f"{nm:18s} {x['TP']:5d} {x['FN']:5d} {x['FP']:5d} {x['TN']:5d} {100*x['recall']:8.2f} {100*x['FPR']:7.2f} {100*x['precision']:7.2f} {x['F1']:6.3f} {100*x['accuracy']:7.2f} {100*x['miss_upper95']:10.3f}")
    P("\nDetection rate (%) by operation (controls show the flag rate: lower is better):")
    ops = CONTENT_OPS + ["unchanged", "touched"]
    P(f"{'method':18s}" + "".join(f"{o:>11s}" for o in ops))
    for m, nm in (("naive", "size+timestamp"), ("md5", "MD5"), ("sha1", "SHA-1"), ("sha256", "SHA-256")):
        P(f"{nm:18s}" + "".join(f"{R['by_op'][m][o]:11.1f}" for o in ops))
    P("\nDetection rate (%) by file type:")
    for m in ("naive", "sha256"):
        P(f"{m:10s} " + "  ".join(f"{k}={v:.1f}" for k, v in R["by_kind"][m].items()))
    st = R["structural"]
    P(f"\nStructural changes correctly classified (of {st['trials']} trials each): " + ", ".join(f"{k}={v}" for k, v in st["correct"].items()))
    P("Edge cases: " + "; ".join(f"{k}: {v}" for k, v in R["edge"].items()))
    av = {a: statistics.mean(v) for a, v in R["avalanche"].items()}
    sd = statistics.stdev(R["avalanche"]["sha256"])
    P(f"\n=== AVALANCHE === mean fraction of flipped digest bits: " + ", ".join(f"{a}={100*v:.2f}%" for a, v in av.items()) + f" | SHA-256 SD = {100*sd:.2f}% (ideal 50%)")
    P(f"\n=== TIMING at {big} MiB ({c['runs']} runs; warm cache) ===")
    for a_ in ALGOS:
        x = S["per_algo"][a_]
        P(f"{LABEL[a_]:9s} time {x['time_mean']:.3f} +/- {x['time_sd']:.3f} s | throughput {x['thr_mean']:.0f} +/- {x['thr_sd']:.0f} MiB/s | 95% CI [{x['thr_ci'][0]:.0f}, {x['thr_ci'][1]:.0f}]")
    if R["timing"]["external"]:
        m, s = mean_sd(R["timing"]["external"][big]); P(f"{R['timing']['external_tool']} (incl. process start-up) time {m:.3f} +/- {s:.3f} s")
    P("Paired tests on per-run times (SHA-256 vs other):")
    for k_, t in S["tests"].items(): P(f"  {k_}: " + ", ".join(f"{a}={b:.4g}" for a, b in t.items()))
    if not sps: P("  (scipy not installed: p-values skipped)")
    f = S["linear_fit_sha256"]
    P(f"SHA-256 time vs size, linear fit: slope {f['slope_s_per_mib']*1000:.3f} ms/MiB, intercept {f['intercept_s']*1000:.2f} ms, R^2 = {f['r2']:.5f}")
    P("\nMean hashing time (s) by size:")
    P(f"{'MiB':>8s}" + "".join(f"{LABEL[a_]:>12s}" for a_ in ALGOS))
    for s in R["timing"]["sizes"]:
        P(f"{s:8d}" + "".join(f"{statistics.mean(R['timing']['times'][a_][s]):12.4f}" for a_ in ALGOS))
    P("\n=== CHUNK SIZE (tuning file, SHA-256) ===")
    for ch in sorted(R["chunks"]["times"]):
        m, s = mean_sd(R["chunks"]["times"][ch]); P(f"{ch // 1024:7d} KiB: {m:.4f} +/- {s:.4f} s")
    P("\n=== PEAK MEMORY (tracemalloc, MiB) ===")
    P(f"{'file MiB':>9s}{'chunked':>12s}{'whole-file':>14s}")
    for s in R["memory"]["sizes"]:
        P(f"{s:9d}{R['memory']['chunked'][s]/MiB:12.2f}{R['memory']['whole'][s]/MiB:14.2f}")
    P("\n=== MANY SMALL FILES (verify, SHA-256) ===")
    for k_ in R["files_scaling"]["counts"]:
        m, s = mean_sd(R["files_scaling"]["times"][k_]); P(f"{k_:6d} files: {m:.3f} +/- {s:.3f} s  ({k_/m:.0f} files/s)")
    open(path, "w", encoding="utf-8").write("\n".join(L))


if __name__ == "__main__":
    main()
