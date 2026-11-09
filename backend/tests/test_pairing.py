from app.crypto import pairing as P


def test_bilinearity():
    a, b = P.rand_scalar(), P.rand_scalar()
    lhs = P.pair(P.g1_mul(P.GEN1, a), P.g2_mul(P.GEN2, b))
    rhs = P.gt_pow(P.pair(P.GEN1, P.GEN2), a * b)
    assert lhs == rhs


def test_non_degenerate():
    assert P.pair(P.GEN1, P.GEN2) != P.gt_one()


def test_g1_roundtrip():
    pt = P.g1_mul(P.GEN1, P.rand_scalar())
    data = P.g1_to_bytes(pt)
    assert len(data) == 48
    assert P.g1_to_bytes(P.g1_from_bytes(data)) == data


def test_g2_roundtrip():
    pt = P.g2_mul(P.GEN2, P.rand_scalar())
    data = P.g2_to_bytes(pt)
    assert len(data) == 96
    assert P.g2_to_bytes(P.g2_from_bytes(data)) == data


def test_gt_roundtrip():
    x = P.gt_pow(P.pair(P.GEN1, P.GEN2), P.rand_scalar())
    data = P.gt_to_bytes(x)
    assert len(data) == 576
    assert P.gt_from_bytes(data) == x


def test_hash_to_g2_is_deterministic_and_distinct():
    a1 = P.g2_to_bytes(P.hash_to_g2("Role=Reviewer"))
    a2 = P.g2_to_bytes(P.hash_to_g2("Role=Reviewer"))
    b = P.g2_to_bytes(P.hash_to_g2("JournalID=JIKI"))
    assert a1 == a2
    assert a1 != b


def test_scalar_range_and_inverse():
    for _ in range(5):
        x = P.rand_scalar()
        assert 1 <= x < P.ORDER
        assert (x * P.inv_mod(x)) % P.ORDER == 1