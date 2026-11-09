import json

import httpx
import pytest

from app.ipfs import IPFSError, PinataClient

CID = "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy"


def make_client(handler, **kwargs):
    transport = httpx.MockTransport(handler)
    return PinataClient("test-jwt", "https://gateway.example/ipfs/",
                        client=httpx.Client(transport=transport),
                        retry_delay=0, **kwargs)


def test_upload_sends_bearer_token_public_network_and_returns_cid():
    seen = {}

    def handler(request: httpx.Request):
        seen["url"] = str(request.url)
        seen["auth"] = request.headers["authorization"]
        seen["body"] = request.content
        return httpx.Response(200, json={"data": {"cid": CID, "id": "x", "size": 3}})

    cid = make_client(handler).upload(b"abc", name="pkg.json")
    assert cid == CID
    assert seen["url"] == "https://uploads.pinata.cloud/v3/files"
    assert seen["auth"] == "Bearer test-jwt"
    assert b'name="network"' in seen["body"] and b"public" in seen["body"]
    assert b"abc" in seen["body"]


def test_upload_http_error_is_reported_without_leaking_the_jwt():
    client = make_client(lambda r: httpx.Response(401, text="unauthorized"))
    with pytest.raises(IPFSError) as err:
        client.upload(b"abc")
    assert "401" in str(err.value) and "test-jwt" not in str(err.value)


def test_upload_unexpected_response_shape():
    client = make_client(lambda r: httpx.Response(200, json={"oops": 1}))
    with pytest.raises(IPFSError):
        client.upload(b"abc")


def test_download_uses_gateway_url():
    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        return httpx.Response(200, content=b"payload")

    assert make_client(handler).download(CID) == b"payload"
    assert seen["url"] == f"https://gateway.example/ipfs/{CID}"


def test_download_retries_until_available():
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        return httpx.Response(404) if calls["n"] < 3 else httpx.Response(200, content=b"ok")

    assert make_client(handler).download(CID) == b"ok"
    assert calls["n"] == 3


def test_download_gives_up_after_retries():
    client = make_client(lambda r: httpx.Response(504))
    with pytest.raises(IPFSError):
        client.download(CID)


@pytest.mark.parametrize("bad", ["", "../etc/passwd", "bafy/../x", "a b c", "short"])
def test_invalid_cid_is_rejected(bad):
    with pytest.raises(IPFSError):
        make_client(lambda r: httpx.Response(200, content=b"x")).download(bad)


def test_empty_jwt_is_rejected():
    with pytest.raises(IPFSError):
        PinataClient("")