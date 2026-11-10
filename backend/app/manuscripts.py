"""Manuscript endpoints: upload (encrypt + pin to IPFS), list, anchor tx hash, download (decrypt)."""

import json

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, Response, UploadFile
from pydantic import BaseModel, field_validator

from . import config
from .crypto import cpabe, hybrid
from .crypto.cpabe import PolicyNotSatisfied
from .crypto.gcm import InvalidTag
from .crypto.policy import PolicyError, leaves, parse_policy, satisfies
from .db import Database, ManuscriptExists
from .deps import ATTRIBUTE, TX_HASH, current_user, get_db, require_role
from .ipfs import IPFSError, PinataClient

MAX_PDF_BYTES = 30 * 1024 * 1024      # 30 MB (the benchmarks go up to 20 MB)
MAX_LEAVES = 20
MAX_POLICY_CHARS = 1000

router = APIRouter(prefix="/api/manuscripts", tags=["manuscripts"])


# ------------------------------------------------------------------------ helpers
def get_ipfs(request: Request):
    if request.app.state.ipfs is None:
        try:
            request.app.state.ipfs = PinataClient(config.pinata_jwt(), config.ipfs_gateway())
        except IPFSError as exc:
            raise HTTPException(503, str(exc))
    return request.app.state.ipfs


def validate_policy(text: str) -> str:
    text = text.strip()
    if len(text) > MAX_POLICY_CHARS:
        raise HTTPException(422, "policy is too long")
    try:
        tree = parse_policy(text)
    except PolicyError as exc:
        raise HTTPException(422, f"invalid policy: {exc}")
    found = leaves(tree)
    if len(found) > MAX_LEAVES:
        raise HTTPException(422, f"policy has more than {MAX_LEAVES} attributes")
    for leaf in found:
        if not ATTRIBUTE.match(leaf.attribute):
            raise HTTPException(422, f"bad attribute '{leaf.attribute}': use Key=Value")
    return text


def public_manuscript(row) -> dict:
    return {
        "id": row["id"],
        "cid": row["cid"],
        "title": row["title"],
        "policy": row["policy"],
        "doc_hash": row["doc_hash"],
        "tx_hash": row["tx_hash"],
        "owner": row["owner"],
        "created_at": row["created_at"],
    }


def user_attributes(user) -> set:
    return set(json.loads(user["attributes"])) if user["attributes"] else set()


def matches(user, row) -> bool:
    """Does this reviewer's attribute key satisfy the manuscript's policy?"""
    return bool(user["secret_key"]) and satisfies(parse_policy(row["policy"]), user_attributes(user))


def require_access(user, row, db: Database) -> None:
    """Who may see a manuscript at all: its owner, an admin, or a reviewer assigned to it."""
    if user["role"] == "researcher" and row["owner_id"] != user["id"]:
        raise HTTPException(403, "not your manuscript")
    if user["role"] == "reviewer" and not db.is_assigned(row["id"], user["id"]):
        raise HTTPException(403, "you are not assigned to this manuscript")


def describe(user, row, assignments) -> dict:
    """The manuscript as this particular user is allowed to see it."""
    item = public_manuscript(row)
    mine = [a for a in assignments if a["manuscript_id"] == row["id"]]
    item["reviewer_count"] = len(mine)
    if user["role"] == "reviewer":
        item["match"] = matches(user, row)
    if user["role"] == "admin":
        item["reviewers"] = [{"id": a["reviewer_id"], "username": a["reviewer"],
                              "wallet_address": a["wallet_address"], "tx_hash": a["tx_hash"]} for a in mine]
    return item


class AnchorRequest(BaseModel):
    tx_hash: str

    @field_validator("tx_hash")
    @classmethod
    def _check(cls, v):
        if not TX_HASH.match(v):
            raise ValueError("tx_hash must be 0x followed by 64 hex characters")
        return v.lower()


class AssignRequest(BaseModel):
    reviewer_id: int
    tx_hash: str

    @field_validator("tx_hash")
    @classmethod
    def _check(cls, v):
        if not TX_HASH.match(v):
            raise ValueError("tx_hash must be 0x followed by 64 hex characters")
        return v.lower()


# ---------------------------------------------------------------------- endpoints
@router.post("", status_code=201)
def upload_manuscript(request: Request,
                      title: str = Form(min_length=1, max_length=200),
                      policy: str = Form(...),
                      file: UploadFile = File(...),
                      user=Depends(require_role("researcher")),
                      db: Database = Depends(get_db)):
    """Encrypt the PDF in memory, pin the package to IPFS, record it. Nothing sensitive is written to disk."""
    policy = validate_policy(policy)
    data = file.file.read(MAX_PDF_BYTES + 1)
    if len(data) > MAX_PDF_BYTES:
        raise HTTPException(413, "file is too large")
    if not data.startswith(b"%PDF-"):
        raise HTTPException(415, "only PDF files are accepted")

    ipfs = get_ipfs(request)                                   # fail early, before the slow part
    package = hybrid.encrypt_document(request.app.state.pk, data, policy)
    del data                                                   # plaintext leaves memory with the request

    try:
        cid = ipfs.upload(package.data, name=f"manuscript-{package.doc_hash.hex()[:12]}.json")
    except IPFSError as exc:
        raise HTTPException(502, f"IPFS upload failed: {exc}")

    try:
        db.create_manuscript(cid, title, policy, package.doc_hash_hex, user["id"])
    except ManuscriptExists:
        raise HTTPException(409, "this package is already recorded")
    return describe(user, db.get_manuscript_by_cid(cid), [])


@router.get("")
def list_manuscripts(user=Depends(current_user), db: Database = Depends(get_db)):
    """Researchers: their own. Reviewers: the ones assigned to them (with a `match` flag). Admins: all."""
    if user["role"] == "researcher":
        rows = db.list_manuscripts(owner_id=user["id"])
    elif user["role"] == "reviewer":
        rows = db.list_assigned_manuscripts(user["id"])
    else:
        rows = db.list_manuscripts()
    assignments = db.list_assignments()
    return [describe(user, row, assignments) for row in rows]


@router.get("/{cid}")
def get_manuscript(cid: str, user=Depends(current_user), db: Database = Depends(get_db)):
    row = db.get_manuscript_by_cid(cid)
    if row is None:
        raise HTTPException(404, "manuscript not found")
    require_access(user, row, db)
    return describe(user, row, db.list_assignments())


@router.post("/{cid}/anchor")
def anchor_manuscript(cid: str, body: AnchorRequest,
                      user=Depends(require_role("researcher")), db: Database = Depends(get_db)):
    """The frontend calls this after MetaMask confirms submitManuscript(): remember the transaction."""
    row = db.get_manuscript_by_cid(cid)
    if row is None or row["owner_id"] != user["id"]:
        raise HTTPException(404, "manuscript not found")
    db.set_manuscript_tx(cid, body.tx_hash)
    return describe(user, db.get_manuscript_by_cid(cid), db.list_assignments())


@router.post("/{cid}/assign")
def assign_reviewer(cid: str, body: AssignRequest,
                    user=Depends(require_role("admin")), db: Database = Depends(get_db)):
    """The admin calls this after MetaMask confirms assignReviewer(): mirror the assignment here."""
    row = db.get_manuscript_by_cid(cid)
    if row is None:
        raise HTTPException(404, "manuscript not found")
    reviewer = db.get_user(body.reviewer_id)
    if reviewer is None:
        raise HTTPException(404, "reviewer not found")
    if reviewer["role"] != "reviewer":
        raise HTTPException(400, "only reviewers can be assigned to a manuscript")
    db.assign_reviewer(row["id"], reviewer["id"], body.tx_hash)
    return describe(user, row, db.list_assignments())


@router.get("/{cid}/package")
def get_package(cid: str, request: Request,
                user=Depends(current_user), db: Database = Depends(get_db)):
    """The encrypted package exactly as stored on IPFS. The browser hashes it and checks the hash on-chain."""
    row = db.get_manuscript_by_cid(cid)
    if row is None:
        raise HTTPException(404, "manuscript not found")
    require_access(user, row, db)
    try:
        data = get_ipfs(request).download(cid)
    except IPFSError as exc:
        raise HTTPException(502, f"IPFS download failed: {exc}")
    return Response(content=data, media_type="application/octet-stream")


@router.get("/{cid}/download")
def download_manuscript(cid: str, request: Request,
                        user=Depends(require_role("reviewer")), db: Database = Depends(get_db)):
    """Fetch the package from IPFS, check its hash, decrypt with the reviewer's CP-ABE key."""
    row = db.get_manuscript_by_cid(cid)
    if row is None:
        raise HTTPException(404, "manuscript not found")
    require_access(user, row, db)
    if not user["secret_key"]:
        raise HTTPException(403, "no attribute key has been issued to you yet")

    sk = cpabe.SecretKey.from_dict(json.loads(user["secret_key"]))
    if not satisfies(parse_policy(row["policy"]), set(sk.attributes)):
        raise HTTPException(403, detail={
            "error": "access_denied",
            "required_policy": row["policy"],
            "your_attributes": sk.attributes,
        })

    ipfs = get_ipfs(request)
    try:
        package_bytes = ipfs.download(cid)
    except IPFSError as exc:
        raise HTTPException(502, f"IPFS download failed: {exc}")

    expected = bytes.fromhex(row["doc_hash"][2:])
    if not hybrid.verify_hash(package_bytes, expected):
        raise HTTPException(409, "integrity check failed: the stored package does not match its recorded hash")

    try:
        pdf = hybrid.decrypt_document(sk, package_bytes)
    except PolicyNotSatisfied:
        raise HTTPException(403, "your attributes do not satisfy the access policy")
    except (InvalidTag, hybrid.PackageFormatError):
        raise HTTPException(409, "integrity check failed: the document could not be authenticated")

    return Response(content=pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'inline; filename="manuscript-{row["id"]}.pdf"'})