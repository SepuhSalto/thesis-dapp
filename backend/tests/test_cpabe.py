import pytest
from app.crypto import cpabe
from app.crypto.cpabe import PolicyNotSatisfied

POLICY = "Role=Reviewer AND JournalID=JIKI"


@pytest.fixture(scope="module")
def system():
    return cpabe.setup()


def test_authorized_user_recovers_message(system):
    pk, msk = system
    m = cpabe.random_message()
    ct = cpabe.encrypt(pk, m, POLICY)
    sk = cpabe.keygen(msk, ["Role=Reviewer", "JournalID=JIKI"])
    assert cpabe.decrypt(sk, ct) == m


def test_extra_attributes_do_not_hurt(system):
    pk, msk = system
    m = cpabe.random_message()
    ct = cpabe.encrypt(pk, m, POLICY)
    sk = cpabe.keygen(msk, ["Institution=UNUD", "Role=Reviewer", "JournalID=JIKI"])
    assert cpabe.decrypt(sk, ct) == m


@pytest.mark.parametrize("attrs", [
    ["Role=Reviewer", "JournalID=JTECH"],     # one attribute wrong (the Table 7.3 case)
    ["Role=Researcher", "JournalID=JIKI"],    # other attribute wrong
    ["Role=Reviewer"],                        # one attribute missing
    ["Role=Researcher", "JournalID=JTECH"],   # completely different
    [],                                       # no attributes
])
def test_unauthorized_attributes_are_rejected(system, attrs):
    pk, msk = system
    ct = cpabe.encrypt(pk, cpabe.random_message(), POLICY)
    sk = cpabe.keygen(msk, attrs)
    with pytest.raises(PolicyNotSatisfied):
        cpabe.decrypt(sk, ct)


def test_or_and_nested_policies(system):
    pk, msk = system
    policy = "Role=Reviewer AND (JournalID=JIKI OR JournalID=JTECH)"
    m = cpabe.random_message()
    ct = cpabe.encrypt(pk, m, policy)
    for journal in ("JournalID=JIKI", "JournalID=JTECH"):
        sk = cpabe.keygen(msk, ["Role=Reviewer", journal])
        assert cpabe.decrypt(sk, ct) == m
    with pytest.raises(PolicyNotSatisfied):
        cpabe.decrypt(cpabe.keygen(msk, ["JournalID=JIKI"]), ct)


def test_collusion_resistance(system):
    """Two users who each hold one attribute cannot combine keys to open an AND policy."""
    pk, msk = system
    m = cpabe.random_message()
    ct = cpabe.encrypt(pk, m, POLICY)
    alice = cpabe.keygen(msk, ["Role=Reviewer"])
    bob = cpabe.keygen(msk, ["JournalID=JIKI"])
    franken = cpabe.SecretKey(
        attributes=["Role=Reviewer", "JournalID=JIKI"],
        d=alice.d,
        components={
            "Role=Reviewer": alice.components["Role=Reviewer"],
            "JournalID=JIKI": bob.components["JournalID=JIKI"],
        },
    )
    assert cpabe.decrypt(franken, ct) != m


def test_encryption_is_randomized(system):
    pk, _ = system
    m = cpabe.random_message()
    assert cpabe.encrypt(pk, m, POLICY).to_bytes() != cpabe.encrypt(pk, m, POLICY).to_bytes()


def test_serialization_roundtrips(system):
    pk, msk = system
    m = cpabe.random_message()
    pk2 = cpabe.PublicKey.from_dict(pk.to_dict())
    msk2 = cpabe.MasterKey.from_dict(msk.to_dict())
    sk = cpabe.keygen(msk2, ["Role=Reviewer", "JournalID=JIKI"])
    sk2 = cpabe.SecretKey.from_dict(sk.to_dict())
    ct = cpabe.encrypt(pk2, m, POLICY)
    ct2 = cpabe.Ciphertext.from_bytes(POLICY, ct.to_bytes())
    assert cpabe.decrypt(sk2, ct2) == m


def test_ciphertext_size_formula(system):
    pk, _ = system
    for policy, n in [("A", 1), (POLICY, 2), ("A AND B AND C AND D AND E", 5)]:
        ct = cpabe.encrypt(pk, cpabe.random_message(), policy)
        assert len(ct.to_bytes()) == cpabe.ciphertext_size(n)


def test_wrong_length_ciphertext_rejected(system):
    with pytest.raises(ValueError):
        cpabe.Ciphertext.from_bytes(POLICY, b"\x00" * 100)