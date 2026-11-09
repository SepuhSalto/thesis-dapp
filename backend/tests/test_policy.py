import pytest
from app.crypto.policy import parse_policy, leaves, satisfies, Leaf, Gate, PolicyError


def test_single_attribute():
    assert parse_policy("Role=Reviewer") == Leaf("Role=Reviewer")


def test_and_policy_from_proposal():
    tree = parse_policy("Role=Reviewer AND JournalID=JIKI")
    assert isinstance(tree, Gate) and tree.threshold == 2
    assert [l.attribute for l in leaves(tree)] == ["Role=Reviewer", "JournalID=JIKI"]


def test_three_way_and_is_flat():
    tree = parse_policy("A AND B AND C")
    assert tree.threshold == 3 and len(tree.children) == 3


def test_or_policy():
    tree = parse_policy("A OR B")
    assert tree.threshold == 1 and len(tree.children) == 2


def test_and_binds_tighter_than_or():
    tree = parse_policy("A OR B AND C")      # = A OR (B AND C)
    assert tree.threshold == 1
    assert isinstance(tree.children[0], Leaf)
    assert tree.children[1].threshold == 2


def test_parentheses_override():
    tree = parse_policy("(A OR B) AND C")
    assert tree.threshold == 2
    assert tree.children[0].threshold == 1


def test_satisfies():
    tree = parse_policy("Role=Reviewer AND (JournalID=JIKI OR JournalID=JTECH)")
    assert satisfies(tree, {"Role=Reviewer", "JournalID=JIKI"})
    assert satisfies(tree, {"Role=Reviewer", "JournalID=JTECH", "X=Y"})
    assert not satisfies(tree, {"Role=Reviewer"})
    assert not satisfies(tree, {"Role=Researcher", "JournalID=JIKI"})
    assert not satisfies(tree, set())


@pytest.mark.parametrize("bad", ["", "   ", "A AND", "AND A", "(A AND B", "A AND B)", "A B", "()"])
def test_malformed_policies(bad):
    with pytest.raises(PolicyError):
        parse_policy(bad)


def test_leaf_order_is_stable():
    tree = parse_policy("A AND (B OR C) AND D")
    assert [l.attribute for l in leaves(tree)] == ["A", "B", "C", "D"]