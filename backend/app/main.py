"""FastAPI backend: accounts, login, the Attribute Authority (admin), and manuscripts."""

from pathlib import Path
from typing import List, Literal, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator
from starlette.formparsers import MultiPartParser

from . import auth, authority, config, manuscripts
from .crypto import cpabe
from .db import Database, UsernameTaken
from .deps import ATTRIBUTE, USERNAME, WALLET, current_user, get_db, public_user, require_role

SESSION_TTL = 8 * 3600
DEFAULT_DATA_DIR = Path(__file__).resolve().parents[1] / "authority_keys"

# Uploads above 1 MB normally go to a temporary file. Keep every accepted upload in memory instead, so the
# plaintext PDF never touches the disk. Larger bodies are refused before they are read (see limit_body).
MAX_BODY_BYTES = manuscripts.MAX_PDF_BYTES + 1024 * 1024
MultiPartParser.spool_max_size = MAX_BODY_BYTES


# ----------------------------------------------------------------- request models
class RegisterRequest(BaseModel):
    username: str
    password: str = Field(min_length=8, max_length=128)
    role: Literal["researcher", "reviewer"]
    wallet_address: Optional[str] = None

    @field_validator("username")
    @classmethod
    def _check_username(cls, v):
        if not USERNAME.match(v):
            raise ValueError("username must be 3-32 characters: letters, digits, _ . - and single spaces between words")
        return v

    @field_validator("wallet_address")
    @classmethod
    def _check_wallet(cls, v):
        if v is not None and not WALLET.match(v):
            raise ValueError("wallet_address must look like 0x followed by 40 hex characters")
        return v


class LoginRequest(BaseModel):
    username: str
    password: str


class WalletRequest(BaseModel):
    wallet_address: str

    @field_validator("wallet_address")
    @classmethod
    def _check_wallet(cls, v):
        if not WALLET.match(v):
            raise ValueError("wallet_address must look like 0x followed by 40 hex characters")
        return v


class IssueKeyRequest(BaseModel):
    attributes: List[str] = Field(min_length=1, max_length=20)

    @field_validator("attributes")
    @classmethod
    def _check_attributes(cls, values):
        for a in values:
            if not ATTRIBUTE.match(a) or a.upper() in ("AND", "OR"):
                raise ValueError(f"bad attribute '{a}': use Key=Value with letters, digits, _ . -")
        return list(dict.fromkeys(values))


# ---------------------------------------------------------------------- the app
def create_app(data_dir: Optional[Path] = None, db_settings: Optional[dict] = None,
               ipfs=None, chain=None) -> FastAPI:
    """`ipfs` can be any object with upload(bytes, name)->cid and download(cid)->bytes (tests use a fake).
    `chain` can be any object with the methods of chain.RegistryClient."""
    data_dir = Path(data_dir) if data_dir else DEFAULT_DATA_DIR
    app = FastAPI(title="Thesis DApp backend")
    app.state.db = Database(db_settings or config.db_settings())
    app.state.pk, app.state.msk = authority.load_or_create(data_dir)
    app.state.data_dir = data_dir
    app.state.ipfs = ipfs          # None = create the Pinata client on first use
    app.state.chain = chain        # None = create the Sepolia reader on first use

    @app.middleware("http")
    async def limit_body(request: Request, call_next):
        if request.method in ("POST", "PUT"):
            length = request.headers.get("content-length", "")
            if "multipart" in request.headers.get("content-type", "") and not length.isdigit():
                return JSONResponse({"detail": "Content-Length is required"}, 411)
            if length.isdigit() and int(length) > MAX_BODY_BYTES:
                return JSONResponse({"detail": "file is too large"}, 413)
        return await call_next(request)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],   # Vite dev server
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.include_router(manuscripts.router)

    @app.get("/api/health")
    def health():
        return {"status": "ok"}

    @app.get("/api/public-key")
    def public_key(request: Request):
        return request.app.state.pk.to_dict()

    # ------------------------------------------------------------------- accounts
    @app.post("/api/auth/register", status_code=201)
    def register(body: RegisterRequest, db: Database = Depends(get_db)):
        try:
            user_id = db.create_user(body.username, auth.hash_password(body.password),
                                     body.role, body.wallet_address)
        except UsernameTaken:
            raise HTTPException(409, "username already taken")
        return public_user(db.get_user(user_id))

    @app.post("/api/auth/login")
    def login(body: LoginRequest, db: Database = Depends(get_db)):
        row = db.get_user_by_username(body.username)
        # same error for unknown user and wrong password
        if row is None or not auth.verify_password(body.password, row["password_hash"]):
            raise HTTPException(401, "wrong username or password")
        token = auth.new_token()
        db.create_session(auth.token_hash(token), row["id"], SESSION_TTL)
        return {"token": token, "user": public_user(row)}

    @app.post("/api/auth/logout", status_code=204)
    def logout(authorization: str = Header(default=""), db: Database = Depends(get_db),
               user=Depends(current_user)):
        db.delete_session(auth.token_hash(authorization[7:]))

    @app.put("/api/auth/wallet")
    def set_wallet(body: WalletRequest, db: Database = Depends(get_db), user=Depends(current_user)):
        db.set_user_wallet(user["id"], body.wallet_address)
        return public_user(db.get_user(user["id"]))

    @app.get("/api/auth/me")
    def me(user=Depends(current_user)):
        return public_user(user)

    # ------------------------------------------------- Attribute Authority (admin)
    @app.get("/api/admin/users")
    def admin_list_users(db: Database = Depends(get_db), admin=Depends(require_role("admin"))):
        return [public_user(r) for r in db.list_users()]

    @app.post("/api/admin/users/{user_id}/key")
    def admin_issue_key(user_id: int, body: IssueKeyRequest, request: Request,
                        db: Database = Depends(get_db), admin=Depends(require_role("admin"))):
        target = db.get_user(user_id)
        if target is None:
            raise HTTPException(404, "user not found")
        if target["role"] != "reviewer":
            raise HTTPException(400, "attribute keys are issued to reviewers only")
        secret_key = cpabe.keygen(request.app.state.msk, body.attributes)
        db.set_user_key(user_id, body.attributes, secret_key.to_dict())
        return public_user(db.get_user(user_id))

    @app.delete("/api/admin/users/{user_id}/key", status_code=204)
    def admin_revoke_key(user_id: int, db: Database = Depends(get_db),
                         admin=Depends(require_role("admin"))):
        if db.get_user(user_id) is None:
            raise HTTPException(404, "user not found")
        db.clear_user_key(user_id)

    return app


def get_default_app() -> FastAPI:
    """Entry point for uvicorn:  uvicorn app.main:get_default_app --factory"""
    return create_app()