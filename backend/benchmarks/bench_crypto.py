"""Performance and overhead benchmarks from the proposal (section 7.6.2 and 7.6.3).

Run from the backend folder:

    python -m benchmarks.bench_crypto all              # everything (AES alone takes hours)
    python -m benchmarks.bench_crypto aes              # Table 7.4  AES-256-GCM, 1/5/10/20 MB
    python -m benchmarks.bench_crypto cpabe            # Table 7.5  CP-ABE, 2/5/10 attributes
    python -m benchmarks.bench_crypto overhead         # storage overhead of the encrypted package
    python -m benchmarks.bench_crypto all --quick      # 3 iterations, 1 MB only: a dry run in minutes

Method: every scenario runs WARMUP untimed iterations, then ITERATIONS timed ones (defaults 5 and 30).
Results (mean, sample standard deviation, min, max, every raw sample) are written to a JSON file
after each scenario, so an interrupted run keeps what it finished. Use --resume FILE to continue.
"""

import argparse
import gc
import json
import os
import platform
import statistics
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

from app.crypto import cpabe, gcm, hybrid

RESULTS_DIR = Path(__file__).resolve().parent / "results"
AES_POLICY = b"Role=Reviewer AND JournalID=JIKI"          # bound in as AAD, like in the real system
OVERHEAD_POLICY = "Role=Reviewer AND JournalID=JIKI"
MB = 1024 * 1024


# ------------------------------------------------------------------------ helpers
def ms(ns: int) -> float:
    return ns / 1e6


def summarize(samples_ms):
    return {
        "n": len(samples_ms),
        "mean_ms": statistics.mean(samples_ms),
        "std_ms": statistics.stdev(samples_ms) if len(samples_ms) > 1 else 0.0,
        "min_ms": min(samples_ms),
        "max_ms": max(samples_ms),
        "samples_ms": samples_ms,
    }


def add_totals(enc, dec):
    total = [a + b for a, b in zip(enc, dec)]
    return {"encrypt": summarize(enc), "decrypt": summarize(dec), "total": summarize(total)}


def environment():
    cpu = "unknown"
    try:
        with open("/proc/cpuinfo") as f:
            cpu = next(line.split(":", 1)[1].strip() for line in f if line.startswith("model name"))
    except (OSError, StopIteration):
        cpu = platform.processor() or cpu
    return {
        "date": datetime.now().isoformat(timespec="seconds"),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "cpu": cpu,
        "cpu_count": os.cpu_count(),
        "note": "pure-Python implementation; timings depend on the hardware",
    }


def dummy_pdf(size_bytes: int) -> bytes:
    head = b"%PDF-1.7\n"
    return head + os.urandom(size_bytes - len(head) - 6) + b"\n%%EOF"


class Progress:
    def __init__(self, label, total):
        self.label, self.total, self.start = label, total, time.time()

    def tick(self, done, extra=""):
        elapsed = time.time() - self.start
        eta = elapsed / done * (self.total - done) if done else 0
        print(f"  {self.label}: {done}/{self.total}  {extra}  (elapsed {elapsed/60:.1f} min, ~{eta/60:.1f} min left)",
              flush=True)


# ---------------------------------------------------------------------------- AES
def bench_aes(size_mb: int, iterations: int, warmup: int, workdir: Path):
    """Encrypt = read file -> AES-256-GCM -> write ciphertext.  Decrypt = read ciphertext -> decrypt + verify tag."""
    plain_path = workdir / f"dummy_{size_mb}MB.pdf"
    cipher_path = workdir / f"dummy_{size_mb}MB.enc"
    original = dummy_pdf(size_mb * MB)
    plain_path.write_bytes(original)

    enc_ms, dec_ms = [], []
    progress = Progress(f"AES {size_mb} MB", warmup + iterations)
    for i in range(warmup + iterations):
        key, iv = gcm.generate_key(), gcm.generate_iv()          # fresh (key, iv) every time, untimed
        gc.collect()

        t0 = time.perf_counter_ns()
        data = plain_path.read_bytes()
        encrypted = gcm.gcm_encrypt(key, iv, data, AES_POLICY)
        cipher_path.write_bytes(encrypted)
        t1 = time.perf_counter_ns()

        gc.collect()
        t2 = time.perf_counter_ns()
        blob = cipher_path.read_bytes()
        recovered = gcm.gcm_decrypt(key, iv, blob, AES_POLICY)
        t3 = time.perf_counter_ns()

        if recovered != original:
            raise RuntimeError("round trip failed: decrypted bytes differ from the original")
        if i >= warmup:
            enc_ms.append(ms(t1 - t0))
            dec_ms.append(ms(t3 - t2))
        progress.tick(i + 1, f"enc {ms(t1 - t0)/1000:.1f}s dec {ms(t3 - t2)/1000:.1f}s" + ("  (warm-up)" if i < warmup else ""))

    plain_path.unlink(missing_ok=True)
    cipher_path.unlink(missing_ok=True)
    return {"size_mb": size_mb, **add_totals(enc_ms, dec_ms)}


# -------------------------------------------------------------------------- CP-ABE
def bench_cpabe(n_attrs: int, iterations: int, warmup: int, pk, msk):
    """Policy = AND of n attributes; the key holds exactly those attributes (worst case: all must be paired)."""
    attrs = [f"Attr{i}=Value{i}" for i in range(n_attrs)]
    policy = " AND ".join(attrs)
    sk = cpabe.keygen(msk, attrs)

    enc_ms, dec_ms = [], []
    progress = Progress(f"CP-ABE {n_attrs} attrs", warmup + iterations)
    for i in range(warmup + iterations):
        message = cpabe.random_message()
        gc.collect()

        t0 = time.perf_counter_ns()
        ct = cpabe.encrypt(pk, message, policy)
        t1 = time.perf_counter_ns()
        gc.collect()
        t2 = time.perf_counter_ns()
        recovered = cpabe.decrypt(sk, ct)
        t3 = time.perf_counter_ns()

        if recovered != message:
            raise RuntimeError("round trip failed: CP-ABE decrypted a different message")
        if i >= warmup:
            enc_ms.append(ms(t1 - t0))
            dec_ms.append(ms(t3 - t2))
        progress.tick(i + 1, f"enc {ms(t1 - t0)/1000:.2f}s dec {ms(t3 - t2)/1000:.2f}s" + ("  (warm-up)" if i < warmup else ""))

    return {"attributes": n_attrs, "policy": policy, **add_totals(enc_ms, dec_ms)}


# ------------------------------------------------------------------------ overhead
def overhead_row(pk, plaintext_size: int, policy: str):
    """Size of the exact bytes that go to IPFS, compared with the plaintext PDF."""
    package = hybrid.encrypt_document(pk, dummy_pdf(plaintext_size), policy)
    size = len(package.data)
    return {
        "plaintext_bytes": plaintext_size,
        "package_bytes": size,
        "overhead_bytes": size - plaintext_size,
        "overhead_percent": (size - plaintext_size) / plaintext_size * 100,
        "policy": policy,
    }


def bench_overhead(sizes_mb, attr_counts, pk):
    by_size = []
    for mb in sizes_mb:
        print(f"  overhead: {mb} MB file ...", flush=True)
        by_size.append({"size_mb": mb, **overhead_row(pk, mb * MB, OVERHEAD_POLICY)})
    by_attrs = []
    for n in attr_counts:
        print(f"  overhead: 1 MB file, {n} attributes ...", flush=True)
        policy = " AND ".join(f"Attr{i}=Value{i}" for i in range(n))
        by_attrs.append({"attributes": n, "abe_ciphertext_bytes": cpabe.ciphertext_size(n),
                         **overhead_row(pk, 1 * MB, policy)})
    return {"by_file_size": by_size, "by_attribute_count": by_attrs}


# ------------------------------------------------------------------------- output
def table(headers, rows):
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    out += ["| " + " | ".join(str(c) for c in row) + " |" for row in rows]
    return "\n".join(out)


def fmt(stat):
    return f"{stat['mean_ms']:.1f} ± {stat['std_ms']:.1f}"


def report(results) -> str:
    parts = []
    if "aes" in results:
        rows = [[r["size_mb"], fmt(r["encrypt"]), fmt(r["decrypt"]), fmt(r["total"]), r["total"]["n"]]
                for r in results["aes"]]
        parts.append("### AES-256-GCM (ms, mean ± sample std)\n" +
                     table(["File size (MB)", "Encrypt", "Decrypt", "Encrypt + decrypt", "n"], rows))
    if "cpabe" in results:
        rows = [[r["attributes"], fmt(r["encrypt"]), fmt(r["decrypt"]), fmt(r["total"]), r["total"]["n"]]
                for r in results["cpabe"]]
        parts.append("### CP-ABE (ms, mean ± sample std)\n" +
                     table(["Attributes", "Encrypt", "Decrypt", "Encrypt + decrypt", "n"], rows))
    if "overhead" in results:
        o = results["overhead"]
        rows = [[r["size_mb"], r["plaintext_bytes"], r["package_bytes"], f"{r['overhead_percent']:.2f}%"]
                for r in o["by_file_size"]]
        parts.append("### Storage overhead by file size (2-attribute policy)\n" +
                     table(["File size (MB)", "Plaintext (bytes)", "Package on IPFS (bytes)", "Overhead"], rows))
        rows = [[r["attributes"], r["abe_ciphertext_bytes"], r["package_bytes"], r["overhead_bytes"],
                 f"{r['overhead_percent']:.2f}%"] for r in o["by_attribute_count"]]
        parts.append("### Storage overhead by number of attributes (1 MB file)\n" +
                     table(["Attributes", "CP-ABE ciphertext (bytes)", "Package (bytes)", "Overhead (bytes)", "Overhead"], rows))
    return "\n\n".join(parts)


def save(path: Path, results):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(results, indent=2))
    path.with_suffix(".md").write_text(report(results) + "\n")


# --------------------------------------------------------------------------- main
def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("what", choices=["aes", "cpabe", "overhead", "all"])
    parser.add_argument("--iterations", type=int, default=30)
    parser.add_argument("--warmup", type=int, default=5)
    parser.add_argument("--aes-sizes", default="1,5,10,20", help="file sizes in MB, comma separated")
    parser.add_argument("--attrs", default="2,5,10", help="attribute counts, comma separated")
    parser.add_argument("--quick", action="store_true", help="3 iterations, 1 warm-up, 1 MB only")
    parser.add_argument("--resume", metavar="FILE", help="continue an interrupted run from its JSON file")
    parser.add_argument("--out", metavar="FILE", help="where to write the JSON (default: benchmarks/results/...)")
    args = parser.parse_args()

    iterations, warmup = args.iterations, args.warmup
    sizes = [int(x) for x in args.aes_sizes.split(",")]
    attr_counts = [int(x) for x in args.attrs.split(",")]
    if args.quick:
        iterations, warmup, sizes = 3, 1, [1]

    if args.resume:
        out_path = Path(args.resume)
        results = json.loads(out_path.read_text())
    else:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        out_path = Path(args.out) if args.out else RESULTS_DIR / f"crypto_{stamp}{'_quick' if args.quick else ''}.json"
        results = {"environment": environment(), "settings": {"iterations": iterations, "warmup": warmup}}
    done = lambda key: key in results      # noqa: E731

    print(f"Results file: {out_path}\nIterations: {iterations} (+{warmup} warm-up)\n", flush=True)
    pk, msk = cpabe.setup()

    if args.what in ("aes", "all"):
        results.setdefault("aes", [])
        finished = {r["size_mb"] for r in results["aes"]}
        with tempfile.TemporaryDirectory() as tmp:
            for size in sizes:
                if size in finished:
                    print(f"AES {size} MB already done, skipping")
                    continue
                results["aes"].append(bench_aes(size, iterations, warmup, Path(tmp)))
                save(out_path, results)

    if args.what in ("cpabe", "all"):
        results.setdefault("cpabe", [])
        finished = {r["attributes"] for r in results["cpabe"]}
        for n in attr_counts:
            if n in finished:
                print(f"CP-ABE {n} attributes already done, skipping")
                continue
            results["cpabe"].append(bench_cpabe(n, iterations, warmup, pk, msk))
            save(out_path, results)

    if args.what in ("overhead", "all") and not done("overhead"):
        results["overhead"] = bench_overhead(sizes, attr_counts, pk)
        save(out_path, results)

    print("\n" + report(results))
    print(f"\nSaved: {out_path}  (and {out_path.with_suffix('.md').name})")


if __name__ == "__main__":
    main()