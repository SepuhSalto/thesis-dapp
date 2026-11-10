"""Security and resilience scenarios from the proposal (section 7.6.1, Table 7.3).

Run from the backend folder:

    python -m benchmarks.security_tests              # both scenarios
    python -m benchmarks.security_tests --trials 10  # more repetitions per variant

Scenario 1 - unauthorised access: keys whose attributes do NOT satisfy the policy (partly wrong,
completely different, missing, relabelled, mixed from two users) must fail to decrypt, every time.
A key that does satisfy the policy is tried first as a positive control, so a pass means something.

Scenario 2 - tampering: the encrypted package is modified (one byte changed, data appended,
replaced by a different file of the same size). The SHA-256 recomputed from the modified bytes must
differ from the hash recorded at submission time, every time. The recorded hash and every modified
hash are also saved to a JSON file so the contract can be asked the same question on Sepolia:

    cd ../contracts && npx hardhat run scripts/onchain-tamper.ts   (see that script)

The process exit code is 0 only if every check passed.
"""

import argparse
import hashlib
import json
import os
import random
import sys
from datetime import datetime
from pathlib import Path

from app.crypto import cpabe, hybrid
from app.crypto.cpabe import PolicyNotSatisfied
from app.crypto.gcm import InvalidTag

RESULTS_DIR = Path(__file__).resolve().parent / "results"
POLICY = "Role=Reviewer AND JournalID=JIKI"
MB = 1024 * 1024


def dummy_pdf(size: int) -> bytes:
    return b"%PDF-1.7\n" + os.urandom(size - 15) + b"\n%%EOF"


def try_decrypt(sk, package_bytes, original):
    """-> (blocked, reason). blocked=True means the plaintext was NOT recovered."""
    try:
        plaintext = hybrid.decrypt_document(sk, package_bytes)
    except PolicyNotSatisfied:
        return True, "PolicyNotSatisfied"
    except InvalidTag:
        return True, "InvalidTag (authentication failed)"
    except hybrid.PackageFormatError:
        return True, "PackageFormatError"
    except Exception as exc:                                        # any other failure is still a refusal
        return True, type(exc).__name__
    return (plaintext != original), ("wrong plaintext" if plaintext != original else "PLAINTEXT RECOVERED")


# ------------------------------------------------------------------------ scenario 1
def forged_keys(msk):
    """Keys an attacker could try to build from legitimately issued ones."""
    def issue(attrs):
        return cpabe.keygen(msk, attrs)

    def mixed():                       # collusion: one user has Role, another has JournalID; combine the pieces
        a, b = issue(["Role=Reviewer"]), issue(["JournalID=JIKI"])
        return cpabe.SecretKey(["Role=Reviewer", "JournalID=JIKI"], a.d,
                               {"Role=Reviewer": a.components["Role=Reviewer"],
                                "JournalID=JIKI": b.components["JournalID=JIKI"]})

    def relabelled():                  # a JTECH reviewer renames his JournalID component to claim JIKI
        k = issue(["Role=Reviewer", "JournalID=JTECH"])
        return cpabe.SecretKey(["Role=Reviewer", "JournalID=JIKI"], k.d,
                               {"Role=Reviewer": k.components["Role=Reviewer"],
                                "JournalID=JIKI": k.components["JournalID=JTECH"]})

    return [
        ("wrong_journal (the proposal's case)", lambda: issue(["Role=Reviewer", "JournalID=JTECH"])),
        ("wrong_role", lambda: issue(["Role=Author", "JournalID=JIKI"])),
        ("completely_different", lambda: issue(["Role=Author", "JournalID=JTECH"])),
        ("missing_attribute", lambda: issue(["Role=Reviewer"])),
        ("extra_unrelated_attributes", lambda: issue(["Role=Reviewer", "JournalID=JTECH", "Dept=Informatics", "Level=Senior"])),
        ("case_variant", lambda: issue(["role=reviewer", "journalid=jiki"])),
        ("collusion (components of two users combined)", mixed),
        ("relabelled_component (JTECH key claims JIKI)", relabelled),
    ]


def scenario_1(pk, msk, trials):
    pdf = dummy_pdf(50 * 1024)
    package = hybrid.encrypt_document(pk, pdf, POLICY)
    print(f"Scenario 1: ciphertext policy = {POLICY}", flush=True)

    rows = []
    ok_key = cpabe.keygen(msk, ["Role=Reviewer", "JournalID=JIKI"])
    blocked, reason = try_decrypt(ok_key, package.data, pdf)
    print(f"  control (valid key): {'FAILED to decrypt' if blocked else 'decrypted correctly'}", flush=True)
    control_ok = not blocked

    for name, make_key in forged_keys(msk):
        reasons, blocked_count = {}, 0
        for _ in range(trials):
            blocked, reason = try_decrypt(make_key(), package.data, pdf)
            blocked_count += blocked
            reasons[reason] = reasons.get(reason, 0) + 1
        rows.append({"variant": name, "trials": trials, "blocked": blocked_count, "reasons": reasons,
                     "pass": blocked_count == trials})
        print(f"  {name}: blocked {blocked_count}/{trials}  {reasons}", flush=True)
    return {"policy": POLICY, "control_valid_key_decrypts": control_ok, "variants": rows,
            "pass": control_ok and all(r["pass"] for r in rows)}


# ------------------------------------------------------------------------ scenario 2
def scenario_2(pk, msk, random_flips):
    pdf = dummy_pdf(256 * 1024)
    package = hybrid.encrypt_document(pk, pdf, POLICY)
    original = package.data
    recorded = package.doc_hash                                  # what the smart contract stores
    key = cpabe.keygen(msk, ["Role=Reviewer", "JournalID=JIKI"])
    print(f"\nScenario 2: package {len(original)} bytes, recorded hash 0x{recorded.hex()[:16]}...", flush=True)

    # positive control: the untouched package verifies and decrypts
    control_ok = hybrid.verify_hash(original, recorded) and hybrid.decrypt_document(key, original) == pdf

    other = hybrid.encrypt_document(pk, dummy_pdf(256 * 1024), POLICY).data      # different file, same plaintext size
    rng = random.Random(2026)
    variants = []

    def flip(data, pos):
        b = bytearray(data)
        b[pos] ^= 0x01
        return bytes(b)

    for label, pos in (("first byte", 0), ("middle byte", len(original) // 2), ("last byte", len(original) - 1)):
        variants.append((f"one byte changed ({label}, offset {pos})", flip(original, pos)))
    for _ in range(random_flips):
        pos = rng.randrange(len(original))
        variants.append((f"one byte changed (random offset {pos})", flip(original, pos)))
    for n in (1, 16, 1024):
        variants.append((f"{n} byte(s) appended at the end", original + os.urandom(n)))
    variants.append(("replaced by random bytes of the same size", os.urandom(len(original))))
    variants.append(("replaced by a different valid package of the same size", other))

    rows, hashes = [], []
    for name, modified in variants:
        new_hash = hashlib.sha256(modified).digest()
        detected = not hybrid.verify_hash(modified, recorded)
        _, reason = try_decrypt(key, modified, pdf)
        refused = reason not in ("wrong plaintext", "PLAINTEXT RECOVERED")    # it decrypted = NOT refused
        rows.append({"variant": name, "same_size": len(modified) == len(original), "hash_mismatch_detected": detected,
                     "decryption_also_refused": refused, "decrypt_result": reason, "pass": detected})
        hashes.append({"name": name, "hash": "0x" + new_hash.hex()})
        print(f"  {name}: hash mismatch {'DETECTED' if detected else 'MISSED'}; decrypt: {reason}", flush=True)

    stamp_file = RESULTS_DIR / "tamper_hashes.json"
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp_file.write_text(json.dumps({"original_hash": "0x" + recorded.hex(), "variants": hashes}, indent=2))
    return {"package_bytes": len(original), "control_untouched_ok": control_ok, "variants": rows,
            "hashes_file": str(stamp_file), "pass": control_ok and all(r["pass"] for r in rows)}


# ---------------------------------------------------------------------------- output
def markdown(result):
    s1, s2 = result["scenario_1"], result["scenario_2"]
    out = ["### Scenario 1 - unauthorised access (ciphertext policy: `%s`)" % s1["policy"],
           "", "Control (valid key decrypts): **%s**" % ("OK" if s1["control_valid_key_decrypts"] else "FAILED"), "",
           "| Key variant | Trials | Decryption blocked | Result |", "|---|---|---|---|"]
    out += [f"| {r['variant']} | {r['trials']} | {r['blocked']}/{r['trials']} | {'PASS' if r['pass'] else 'FAIL'} |"
            for r in s1["variants"]]
    out += ["", "### Scenario 2 - modified ciphertext (hash recomputed vs. hash recorded at submission)", "",
            "Control (untouched package verifies and decrypts): **%s**" % ("OK" if s2["control_untouched_ok"] else "FAILED"), "",
            "| Modification | Same size | Hash mismatch detected | Decryption also refused | Result |", "|---|---|---|---|---|"]
    out += [f"| {r['variant']} | {'yes' if r['same_size'] else 'no'} | {'yes' if r['hash_mismatch_detected'] else 'NO'} | "
            f"{'yes' if r['decryption_also_refused'] else 'no'} | {'PASS' if r['pass'] else 'FAIL'} |" for r in s2["variants"]]
    out += ["", "Note: a valid package of a *different* document decrypts normally with a matching key, because it is "
                "a genuine ciphertext. Only the hash recorded on the blockchain exposes that substitution.",
            "", "**Overall: %s**" % ("ALL PASSED" if s1["pass"] and s2["pass"] else "FAILURES PRESENT")]
    return "\n".join(out)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--trials", type=int, default=5, help="repetitions per key variant in scenario 1")
    parser.add_argument("--random-flips", type=int, default=10, help="extra random single-byte changes in scenario 2")
    args = parser.parse_args()

    pk, msk = cpabe.setup()
    result = {"date": datetime.now().isoformat(timespec="seconds"),
              "scenario_1": scenario_1(pk, msk, args.trials),
              "scenario_2": scenario_2(pk, msk, args.random_flips)}

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    (RESULTS_DIR / f"security_{stamp}.json").write_text(json.dumps(result, indent=2))
    (RESULTS_DIR / f"security_{stamp}.md").write_text(markdown(result) + "\n")
    print("\n" + markdown(result))
    print(f"\nSaved: benchmarks/results/security_{stamp}.json / .md  and  tamper_hashes.json")
    sys.exit(0 if result["scenario_1"]["pass"] and result["scenario_2"]["pass"] else 1)


if __name__ == "__main__":
    main()