"""Live check: upload a tiny file to Pinata, download it back, compare."""

from app import config
from app.ipfs import PinataClient

client = PinataClient(config.pinata_jwt(), config.ipfs_gateway())
payload = b"hello from thesis-dapp smoke test"

cid = client.upload(payload, name="smoke-test.txt")
print("uploaded, CID:", cid)

back = client.download(cid)
print("downloaded content matches:", back == payload)