"""Shared pieces used by the API routers: validation patterns, DB access, authentication."""

import json
import re
from typing import Optional

from fastapi import Depends, Header, HTTPException, Request

from . import auth
from .db import Database

# 3-32 characters; letters, digits, _ . - and single spaces BETWEEN words (no leading/trailing/double spaces)
USERNAME = re.compile(r"^(?=.{3,32}$)[A-Za-z0-9_.-]+(?: [A-Za-z0-9_.-]+)*$")
WALLET = re.compile(r"^0x[0-9a-fA-F]{40}$")
# attributes look like Key=Value; no spaces or parentheses (they would break policies)
ATTRIBUTE = re.compile(r"^[A-Za-z0-9_.-]+=[A-Za-z0-9_.-]+$")
TX_HASH = re.compile(r"^0x[0-9a-fA-F]{64}$")


def public_user(row) -> dict:
    """What clients may see about a user. The secret key is NEVER included."""
    return {
        "id": row["id"],
        "username": row["username"],
        "role": row["role"],
        "wallet_address": row["wallet_address"],
        "attributes": json.loads(row["attributes"]) if row["attributes"] else [],
        "has_key": row["secret_key"] is not None,
    }


def get_db(request: Request) -> Database:
    return request.app.state.db


def current_user(request: Request, authorization: Optional[str] = Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "missing token")
    row = request.app.state.db.get_session_user(auth.token_hash(authorization[7:]))
    if row is None:
        raise HTTPException(401, "invalid or expired token")
    return row


def require_role(*roles: str):
    def dependency(user=Depends(current_user)):
        if user["role"] not in roles:
            raise HTTPException(403, "your role cannot do this")
        return user
    return dependency