"""Manuscript endpoints: upload (encrypt + pin to IPFS), list, anchor tx hash, download (decrypt)."""

import json

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, Response, UploadFile
from pydantic import BaseModel, field_validator

from . import config, priority
from .chain import ChainError, RegistryClient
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


def get_chain(request: Request):
    if request.app.state.chain is None:
        try:
            request.app.state.chain = RegistryClient(config.rpc_url(), config.contract_address(), config.chain_id())
        except ChainError as exc:
            raise HTTPException(503, str(exc))
    return request.app.state.chain


def read_chain(function, *args):
    """Call the chain reader. If it cannot answer, refuse: never fall back to trusting the database."""
    try:
        return function(*args)
    except ChainError as exc:
        raise HTTPException(502, f"blockchain check failed: {exc}")


def require_current(row) -> None:
    if not row["owner_wallet"] or not row["commitment"]:
        raise HTTPException(409, "this manuscript belongs to the old contract; please upload it again")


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
        "owner_wallet": row["owner_wallet"],
        "commitment": row["commitment"],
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
    wallet = user["wallet_address"]
    if not wallet:
        raise HTTPException(400, "link your MetaMask wallet before uploading: the proof of priority is tied to it")
    data = file.file.read(MAX_PDF_BYTES + 1)
    if len(data) > MAX_PDF_BYTES:
        raise HTTPException(413, "file is too large")
    if not data.startswith(b"%PDF-"):
        raise HTTPException(415, "only PDF files are accepted")

    ipfs = get_ipfs(request)                                   # fail early, before the slow part
    secret = priority.new_secret()
    commitment = "0x" + priority.commitment(wallet, secret, data).hex()
    package = hybrid.encrypt_document(request.app.state.pk, data, policy, engine=config.aes_engine())
    del data                                                   # plaintext leaves memory with the request

    try:
        cid = ipfs.upload(package.data, name=f"manuscript-{package.doc_hash.hex()[:12]}.json")
    except IPFSError as exc:
        raise HTTPException(502, f"IPFS upload failed: {exc}")

    try:
        db.create_manuscript(cid, title, policy, package.doc_hash_hex, user["id"],
                             wallet, commitment, secret.hex())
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
def anchor_manuscript(cid: str, body: AnchorRequest, request: Request,
                      user=Depends(require_role("researcher")), db: Database = Depends(get_db)):
    """The frontend calls this after MetaMask confirms submitManuscript(). Believe it only if the chain agrees."""
    row = db.get_manuscript_by_cid(cid)
    if row is None or row["owner_id"] != user["id"]:
        raise HTTPException(404, "manuscript not found")
    require_current(row)
    if not read_chain(get_chain(request).tx_submitted, body.tx_hash, cid, row["owner_wallet"],
                      row["doc_hash"], row["commitment"]):
        raise HTTPException(409, "this transaction did not register this manuscript on the blockchain")
    db.set_manuscript_tx(cid, body.tx_hash)
    return describe(user, db.get_manuscript_by_cid(cid), db.list_assignments())


@router.post("/{cid}/assign")
def assign_reviewer(cid: str, body: AssignRequest, request: Request,
                    user=Depends(require_role("admin")), db: Database = Depends(get_db)):
    """The admin calls this after MetaMask confirms assignReviewer(). Mirrored only if the chain agrees."""
    row = db.get_manuscript_by_cid(cid)
    if row is None:
        raise HTTPException(404, "manuscript not found")
    reviewer = db.get_user(body.reviewer_id)
    if reviewer is None:
        raise HTTPException(404, "reviewer not found")
    if reviewer["role"] != "reviewer":
        raise HTTPException(400, "only reviewers can be assigned to a manuscript")
    require_current(row)
    wallet = reviewer["wallet_address"]
    if not wallet:
        raise HTTPException(400, "this reviewer has not linked a wallet")
    if not read_chain(get_chain(request).tx_assigned, body.tx_hash, cid, row["owner_wallet"], wallet):
        raise HTTPException(409, "this transaction did not assign this reviewer on the blockchain")
    db.assign_reviewer(row["id"], reviewer["id"], body.tx_hash, wallet)
    return describe(user, row, db.list_assignments())


@router.get("/{cid}/receipt")
def get_receipt(cid: str, user=Depends(require_role("researcher")), db: Database = Depends(get_db)):
    """The author's proof-of-priority receipt. With the original PDF it opens the commitment on the blockchain."""
    row = db.get_manuscript_by_cid(cid)
    if row is None or row["owner_id"] != user["id"]:
        raise HTTPException(404, "manuscript not found")
    require_current(row)
    return {
        "type": "thesis-priority-receipt-v1",
        "title": row["title"],
        "cid": cid,
        "doc_hash": row["doc_hash"],
        "owner_wallet": row["owner_wallet"],
        "secret": row["receipt_secret"],
        "commitment": row["commitment"],
        "chain_id": config.chain_id(),
        "contract": config.contract_address(),
        "how_to_verify": "python -m scripts.verify_receipt receipt.json original.pdf",
    }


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
    """Check assignment and hash against the BLOCKCHAIN, then decrypt with the reviewer's CP-ABE key."""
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

    require_current(row)
    chain, owner = get_chain(request), row["owner_wallet"]
    record = read_chain(chain.get_manuscript, cid, owner)
    if record is None:
        raise HTTPException(409, "this manuscript is not registered on the blockchain")
    reviewer_wallet = db.get_assignment(row["id"], user["id"])["reviewer_wallet"]
    if not reviewer_wallet or not read_chain(chain.is_reviewer_assigned, cid, owner, reviewer_wallet):
        raise HTTPException(403, "the blockchain does not list you as a reviewer of this manuscript")

    ipfs = get_ipfs(request)
    try:
        package_bytes = ipfs.download(cid)
    except IPFSError as exc:
        raise HTTPException(502, f"IPFS download failed: {exc}")

    expected = bytes.fromhex(record.doc_hash[2:])              # from the contract, not from our database
    if not hybrid.verify_hash(package_bytes, expected):
        raise HTTPException(409, "integrity check failed: the stored package does not match the hash on the blockchain")

    try:
        pdf = hybrid.decrypt_document(sk, package_bytes, engine=config.aes_engine())
    except PolicyNotSatisfied:
        raise HTTPException(403, "your attributes do not satisfy the access policy")
    except (InvalidTag, hybrid.PackageFormatError):
        raise HTTPException(409, "integrity check failed: the document could not be authenticated")

    return Response(content=pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'inline; filename="manuscript-{row["id"]}.pdf"'})