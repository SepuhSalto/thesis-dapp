"""Security and resilience scenarios from the proposal (section 7.6.1, Table 7.3).

Run from the backend folder:

    python -m benchmarks.security_tests              # both scenarios
    python -m benchmarks.security_tests --trials 30  # more repetitions per variant
    python -m benchmarks.security_tests --with-ipfs  # scenario 2 on a package that is really on Pinata

Scenario 1 - unauthorised access: keys whose attributes do NOT satisfy the policy must fail to decrypt.
Every key is tried twice:
    normal     the key is used as issued; the program sees that the policy is not satisfied and stops
    bypassed   an attacker changes the program: the key CLAIMS the required attributes, so that check passes
               and only the mathematics is left to stop the decryption
A key that does satisfy the policy is tried first as a positive control, so a pass means something.

Scenario 2 - tampering: a gateway or server hands out something else than the registered package (one byte
changed, data appended, replaced by a different file of the same size). The SHA-256 recomputed from the modified bytes must
differ from the hash recorded at submission time, every time. The recorded hash and every modified
hash are also saved to a JSON file so the contract can be asked the same question on Sepolia:

    cd ../contracts && npx hardhat run scripts/onchain-tamper.ts   (see that script)

Scenario 3 - stolen priority: a thief copies the author's commitment or tries to open it with another
wallet, secret or PDF. Only the author's own combination may match.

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

from app import priority
from app.crypto import cpabe, hybrid
from app.crypto.cpabe import PolicyNotSatisfied
from benchmarks.dummy_pdf import dummy_pdf
from app.crypto.gcm import InvalidTag

RESULTS_DIR = Path(__file__).resolve().parent / "results"
POLICY = "Role=Reviewer AND JournalID=JIKI"
MB = 1024 * 1024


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

    def claim(sk):                     # bypass the attribute check: relabel whatever the attacker has
        have = list(sk.components.values())
        wanted = ["Role=Reviewer", "JournalID=JIKI"]
        parts = {a: sk.components.get(a) or have[i % len(have)] for i, a in enumerate(wanted)}
        return cpabe.SecretKey(wanted, sk.d, parts)

    normal = [
        ("wrong_journal (the proposal's case)", lambda: issue(["Role=Reviewer", "JournalID=JTECH"])),
        ("wrong_role", lambda: issue(["Role=Author", "JournalID=JIKI"])),
        ("completely_different", lambda: issue(["Role=Author", "JournalID=JTECH"])),
        ("missing_attribute", lambda: issue(["Role=Reviewer"])),
        ("extra_unrelated_attributes", lambda: issue(["Role=Reviewer", "JournalID=JTECH", "Dept=Informatics", "Level=Senior"])),
        ("case_variant", lambda: issue(["role=reviewer", "journalid=jiki"])),
    ]
    return ([(name, "normal", make) for name, make in normal]
            + [(name, "bypassed", lambda make=make: claim(make())) for name, make in normal]
            + [("collusion (components of two users combined)", "bypassed", mixed),
               ("relabelled_component (JTECH key claims JIKI)", "bypassed", relabelled)])


def scenario_1(pk, msk, trials):
    pdf = dummy_pdf(50 * 1024)
    package = hybrid.encrypt_document(pk, pdf, POLICY)
    print(f"Scenario 1: ciphertext policy = {POLICY}", flush=True)

    rows = []
    ok_key = cpabe.keygen(msk, ["Role=Reviewer", "JournalID=JIKI"])
    blocked, reason = try_decrypt(ok_key, package.data, pdf)
    print(f"  control (valid key): {'FAILED to decrypt' if blocked else 'decrypted correctly'}", flush=True)
    control_ok = not blocked

    for name, mode, make_key in forged_keys(msk):
        reasons, blocked_count = {}, 0
        for _ in range(trials):
            blocked, reason = try_decrypt(make_key(), package.data, pdf)
            blocked_count += blocked
            reasons[reason] = reasons.get(reason, 0) + 1
        stopped_by = {"normal": "attribute check", "bypassed": "mathematics (GCM tag)"}[mode]
        expected = {"normal": "PolicyNotSatisfied", "bypassed": "InvalidTag (authentication failed)"}[mode]
        rows.append({"variant": name, "mode": mode, "stopped_by": stopped_by, "trials": trials,
                     "blocked": blocked_count, "reasons": reasons,
                     "pass": blocked_count == trials and reasons == {expected: trials}})
        print(f"  {name} [{mode}]: blocked {blocked_count}/{trials}  {reasons}", flush=True)
    return {"policy": POLICY, "control_valid_key_decrypts": control_ok, "variants": rows,
            "pass": control_ok and all(r["pass"] for r in rows)}


# ------------------------------------------------------------------------ scenario 2
def scenario_2(pk, msk, random_flips, ipfs=None):
    pdf = dummy_pdf(256 * 1024)
    package = hybrid.encrypt_document(pk, pdf, POLICY)
    original = package.data
    recorded = package.doc_hash                                  # what the smart contract stores
    key = cpabe.keygen(msk, ["Role=Reviewer", "JournalID=JIKI"])
    cid, tampered_cid = None, None
    if ipfs:
        cid = ipfs.upload(original, name="security-test.json")
        tampered_cid = ipfs.upload(original[:-1] + b" ", name="security-test-tampered.json")
        original = ipfs.download(cid)                            # from here on: the bytes IPFS really returned
        print(f"\n  uploaded to IPFS: {cid}; one byte changed gets another CID: {tampered_cid}", flush=True)
    print(f"\nScenario 2: package {len(original)} bytes, recorded hash 0x{recorded.hex()[:16]}...", flush=True)

    # positive control: the untouched package verifies and decrypts
    control_ok = cid != tampered_cid if ipfs else True
    control_ok = control_ok and hybrid.verify_hash(original, recorded) and hybrid.decrypt_document(key, original) == pdf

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
    stamp_file.write_text(json.dumps({"cid": cid, "original_hash": "0x" + recorded.hex(), "variants": hashes}, indent=2))
    return {"package_bytes": len(original), "cid": cid, "tampered_cid": tampered_cid, "control_untouched_ok": control_ok, "variants": rows,
            "hashes_file": str(stamp_file), "pass": control_ok and all(r["pass"] for r in rows)}


# ------------------------------------------------------------------------ scenario 3
def scenario_3():
    author, thief = "0x" + "a1" * 20, "0x" + "66" * 20
    pdf, secret = dummy_pdf(50 * 1024), priority.new_secret()
    on_chain = priority.commitment(author, secret, pdf)          # the thief copies exactly this value
    print("\nScenario 3: stolen priority", flush=True)
    cases = [
        ("author opens the commitment (control)", True, (author, secret, pdf)),
        ("thief copied the commitment and even knows the PDF and the secret", False, (thief, secret, pdf)),
        ("thief knows the PDF but not the secret", False, (thief, priority.new_secret(), pdf)),
        ("author's wallet with a guessed secret", False, (author, priority.new_secret(), pdf)),
        ("author's wallet with a PDF changed by one byte", False, (author, secret, pdf[:-1] + b"!")),
    ]
    rows = []
    for name, expected, args in cases:
        matches = priority.commitment(*args) == on_chain
        rows.append({"case": name, "matches": matches, "expected": expected, "pass": matches == expected})
        print(f"  {name}: {'matches' if matches else 'does not match'}", flush=True)
    return {"cases": rows, "pass": all(r["pass"] for r in rows)}


# ---------------------------------------------------------------------------- output
def markdown(result):
    s1, s2, s3 = result["scenario_1"], result["scenario_2"], result["scenario_3"]
    out = ["### Scenario 1 - unauthorised access (ciphertext policy: `%s`)" % s1["policy"],
           "", "Control (valid key decrypts): **%s**" % ("OK" if s1["control_valid_key_decrypts"] else "FAILED"), "",
           "| Key variant | Attribute check | Stopped by | Trials | Decryption blocked | Result |", "|---|---|---|---|---|---|"]
    out += [f"| {r['variant']} | {r['mode']} | {r['stopped_by']} | {r['trials']} | {r['blocked']}/{r['trials']} | {'PASS' if r['pass'] else 'FAIL'} |"
            for r in s1["variants"]]
    out += ["", "### Scenario 2 - wrong package delivered (hash recomputed vs. hash recorded at submission)", "",
            f"Package on IPFS: `{s2['cid']}`. The same package with one byte changed has another CID: `{s2['tampered_cid']}`."
            if s2["cid"] else "Package kept in memory (run with --with-ipfs for a real IPFS upload).", "",
            "Control (untouched package verifies and decrypts): **%s**" % ("OK" if s2["control_untouched_ok"] else "FAILED"), "",
            "| Modification | Same size | Hash mismatch detected | Decryption also refused | Result |", "|---|---|---|---|---|"]
    out += [f"| {r['variant']} | {'yes' if r['same_size'] else 'no'} | {'yes' if r['hash_mismatch_detected'] else 'NO'} | "
            f"{'yes' if r['decryption_also_refused'] else 'no'} | {'PASS' if r['pass'] else 'FAIL'} |" for r in s2["variants"]]
    out += ["", "Note: a valid package of a *different* document decrypts normally with a matching key, because it is "
                "a genuine ciphertext. Only the hash recorded on the blockchain exposes that substitution.",
            "", "### Scenario 3 - stolen priority (commitment)", "", "| Case | Matches | Expected | Result |", "|---|---|---|---|"]
    out += [f"| {r['case']} | {r['matches']} | {r['expected']} | {'PASS' if r['pass'] else 'FAIL'} |" for r in s3["cases"]]
    out += ["", "**Overall: %s**" % ("ALL PASSED" if s1["pass"] and s2["pass"] and s3["pass"] else "FAILURES PRESENT")]
    return "\n".join(out)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--trials", type=int, default=5, help="repetitions per key variant in scenario 1")
    parser.add_argument("--random-flips", type=int, default=10, help="extra random single-byte changes in scenario 2")
    parser.add_argument("--with-ipfs", action="store_true", help="scenario 2: use a package that is really on Pinata")
    args = parser.parse_args()

    ipfs = None
    if args.with_ipfs:
        from app import config
        from app.ipfs import PinataClient
        ipfs = PinataClient(config.pinata_jwt(), config.ipfs_gateway())

    pk, msk = cpabe.setup()
    result = {"date": datetime.now().isoformat(timespec="seconds"),
              "scenario_1": scenario_1(pk, msk, args.trials),
              "scenario_2": scenario_2(pk, msk, args.random_flips, ipfs),
              "scenario_3": scenario_3()}

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    (RESULTS_DIR / f"security_{stamp}.json").write_text(json.dumps(result, indent=2))
    (RESULTS_DIR / f"security_{stamp}.md").write_text(markdown(result) + "\n")
    print("\n" + markdown(result))
    print(f"\nSaved: benchmarks/results/security_{stamp}.json / .md  and  tamper_hashes.json")
    sys.exit(0 if all(result[f"scenario_{n}"]["pass"] for n in (1, 2, 3)) else 1)


if __name__ == "__main__":
    main()