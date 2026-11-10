import pytest

from app import config


@pytest.mark.parametrize("value, expected", [
    ("", "https://ipfs.io/ipfs"),                                               # empty -> default
    ("   ", "https://ipfs.io/ipfs"),
    ("https://ipfs.io/ipfs", "https://ipfs.io/ipfs"),                          # already fine
    ("https://ipfs.io/ipfs/", "https://ipfs.io/ipfs"),                         # trailing slash removed
    ("my-name.mypinata.cloud", "https://my-name.mypinata.cloud/ipfs"),         # no scheme, no path
    ("my-name.mypinata.cloud/ipfs", "https://my-name.mypinata.cloud/ipfs"),    # no scheme
    ("https://my-name.mypinata.cloud", "https://my-name.mypinata.cloud/ipfs"), # no path
    ("http://localhost:8080/ipfs", "http://localhost:8080/ipfs"),              # explicit http kept
])
def test_gateway_is_normalised(monkeypatch, value, expected):
    monkeypatch.setenv("IPFS_GATEWAY", value)
    assert config.ipfs_gateway() == expected


def test_gateway_defaults_when_unset(monkeypatch):
    monkeypatch.delenv("IPFS_GATEWAY", raising=False)
    assert config.ipfs_gateway() == "https://ipfs.io/ipfs"