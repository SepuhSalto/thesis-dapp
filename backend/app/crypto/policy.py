"""
Access policies for CP-ABE.

A policy is written as text, for example:

    Role=Reviewer AND JournalID=JIKI
    Role=Reviewer AND (JournalID=JIKI OR JournalID=JTECH)

and parsed into an ACCESS TREE:
    - a Leaf holds one attribute string
    - a Gate holds a threshold k and its children; it is satisfied when at
      least k children are satisfied.  AND = (n of n),  OR = (1 of n).

Precedence: AND binds tighter than OR; parentheses override.
"""

import re
from dataclasses import dataclass, field
from typing import List, Set, Union


@dataclass
class Leaf:
    attribute: str


@dataclass
class Gate:
    threshold: int
    children: List["Node"] = field(default_factory=list)


Node = Union[Leaf, Gate]


class PolicyError(ValueError):
    """The policy text is malformed."""


_TOKEN = re.compile(r"\s*(\(|\)|[^\s()]+)")


def _tokenize(text: str) -> List[str]:
    tokens, pos = [], 0
    text = text.strip()
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m:
            break
        tokens.append(m.group(1))
        pos = m.end()
    return tokens


def parse_policy(text: str) -> Node:
    tokens = _tokenize(text)
    if not tokens:
        raise PolicyError("empty policy")
    pos = 0

    def peek():
        return tokens[pos] if pos < len(tokens) else None

    def take():
        nonlocal pos
        tok = tokens[pos]
        pos += 1
        return tok

    def is_op(tok, name):
        return tok is not None and tok.upper() == name

    def parse_expr() -> Node:                       # expr := term (OR term)*
        parts = [parse_term()]
        while is_op(peek(), "OR"):
            take()
            parts.append(parse_term())
        return parts[0] if len(parts) == 1 else Gate(1, parts)

    def parse_term() -> Node:                       # term := factor (AND factor)*
        parts = [parse_factor()]
        while is_op(peek(), "AND"):
            take()
            parts.append(parse_factor())
        return parts[0] if len(parts) == 1 else Gate(len(parts), parts)

    def parse_factor() -> Node:                     # factor := ATTR | '(' expr ')'
        tok = peek()
        if tok is None:
            raise PolicyError("unexpected end of policy")
        if tok == "(":
            take()
            node = parse_expr()
            if peek() != ")":
                raise PolicyError("missing closing parenthesis")
            take()
            return node
        if tok == ")" or tok.upper() in ("AND", "OR"):
            raise PolicyError(f"unexpected '{tok}'")
        take()
        return Leaf(tok)

    tree = parse_expr()
    if pos != len(tokens):
        raise PolicyError(f"unexpected '{tokens[pos]}'")
    return tree


def leaves(node: Node) -> List[Leaf]:
    """All leaves in depth-first, left-to-right order (this order is stable)."""
    if isinstance(node, Leaf):
        return [node]
    out: List[Leaf] = []
    for child in node.children:
        out.extend(leaves(child))
    return out


def satisfies(node: Node, attributes: Set[str]) -> bool:
    """True if the attribute set satisfies the access tree."""
    if isinstance(node, Leaf):
        return node.attribute in attributes
    ok = sum(1 for child in node.children if satisfies(child, attributes))
    return ok >= node.threshold