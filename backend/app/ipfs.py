"""
Pinata (IPFS) client.

    upload(data)  -> CID      pins the bytes on Pinata and returns the content identifier
    download(cid) -> bytes    fetches the bytes back through an IPFS gateway

Uploads use Pinata's v3 Files API. The file is uploaded to the *public* network
because the package is already encrypted; anyone can fetch the CID, but only
holders of a matching CP-ABE key can read the content.
"""

import re
import time

import httpx

UPLOAD_URL = "https://uploads.pinata.cloud/v3/files"
_CID_PATTERN = re.compile(r"^[A-Za-z0-9]{10,200}$")


class IPFSError(Exception):
    """Upload or download failed."""


class PinataClient:
    def __init__(self, jwt: str, gateway_url: str = "https://ipfs.io/ipfs", *,
                 client: httpx.Client = None, timeout: float = 300.0,
                 retries: int = 3, retry_delay: float = 2.0):
        if not jwt:
            raise IPFSError("PINATA_JWT is empty - put it in thesis-dapp/.env")
        self._jwt = jwt
        self._gateway = gateway_url.rstrip("/")
        self._client = client or httpx.Client(timeout=timeout)
        self._retries = retries
        self._retry_delay = retry_delay

    def upload(self, data: bytes, name: str = "manuscript-package.json") -> str:
        try:
            response = self._client.post(
                UPLOAD_URL,
                headers={"Authorization": f"Bearer {self._jwt}"},
                data={"network": "public", "name": name},
                files={"file": (name, data, "application/json")},
            )
        except httpx.HTTPError as exc:
            raise IPFSError(f"could not reach Pinata: {exc}") from exc

        if response.status_code != 200:
            raise IPFSError(f"Pinata upload failed (HTTP {response.status_code}): {response.text[:200]}")
        try:
            return response.json()["data"]["cid"]
        except (ValueError, KeyError, TypeError) as exc:
            raise IPFSError("unexpected response from Pinata") from exc

    def download(self, cid: str) -> bytes:
        if not _CID_PATTERN.match(cid):
            raise IPFSError("invalid CID")
        url = f"{self._gateway}/{cid}"
        last_problem = "unknown error"
        for attempt in range(self._retries):
            try:
                response = self._client.get(url, follow_redirects=True)
                if response.status_code == 200:
                    return response.content
                last_problem = f"HTTP {response.status_code}"
            except httpx.HTTPError as exc:
                last_problem = str(exc)
            if attempt < self._retries - 1:
                time.sleep(self._retry_delay)      # new pins can take a moment to appear
        raise IPFSError(f"could not download {cid}: {last_problem}")