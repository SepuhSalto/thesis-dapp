"""
Read-only client for the ManuscriptRegistry contract (plain JSON-RPC, no private key).

The server never signs anything. It only READS the blockchain, so that it does not have to believe what
the browser or its own database says about a transaction.
"""

import time
from dataclasses import dataclass
from typing import Optional

import httpx

# First 4 bytes of keccak256(signature), and the full hash for events. tests/test_chain.py checks these.
SELECTOR_GET = "5a5bbf80"          # getManuscript(string,address)
SELECTOR_ASSIGNED = "c9a3d855"     # isReviewerAssigned(string,address,address)
# ManuscriptSubmitted(address,string,bytes32,bytes32,uint256)
TOPIC_SUBMITTED = "0x878116366ecb3fc59da8fd97dee40354f889b7485ede668e32fcc1ceade57337"
# ReviewerAssigned(address,address,string)
TOPIC_ASSIGNED = "0xadc49f738c269a062d2211ba356cbf426104254ae119c0cfe7e1e9e8c223600d"


class ChainError(Exception):
    """The blockchain could not be read (network problem, wrong network, not configured)."""


@dataclass(frozen=True)
class ChainRecord:
    doc_hash: str       # 0x + 64 hex
    commitment: str     # 0x + 64 hex
    timestamp: int


# ------------------------------------------------------------------ ABI helpers
def _word_address(address: str) -> str:
    return address.removeprefix("0x").lower().rjust(64, "0")


def encode_call(selector: str, text: str, *addresses: str) -> str:
    """Call data for f(string, address, ...): the string is dynamic, so it goes last with an offset."""
    raw = text.encode("utf-8")
    head = format(32 * (1 + len(addresses)), "064x") + "".join(_word_address(a) for a in addresses)
    padded = raw + b"\x00" * (-len(raw) % 32)
    return "0x" + selector + head + format(len(raw), "064x") + padded.hex()


def _words(data: str):
    data = data.removeprefix("0x")
    return [data[i:i + 64] for i in range(0, len(data), 64)]


def _string_at(data: str, word_index: int) -> str:
    raw = bytes.fromhex(data.removeprefix("0x"))
    offset = int.from_bytes(raw[32 * word_index:32 * (word_index + 1)], "big")
    length = int.from_bytes(raw[offset:offset + 32], "big")
    return raw[offset + 32:offset + 32 + length].decode("utf-8")


class RegistryClient:
    def __init__(self, rpc_url: str, contract: str, chain_id: int, *, client: httpx.Client = None,
                 receipt_retries: int = 6, retry_delay: float = 2.0):
        if not rpc_url or not contract:
            raise ChainError("set SEPOLIA_RPC_URL and CONTRACT_ADDRESS in thesis-dapp/.env")
        self._url, self.contract, self.chain_id = rpc_url, contract.lower(), chain_id
        self._client = client or httpx.Client(timeout=20.0)
        self._retries, self._delay = receipt_retries, retry_delay
        self._network_checked = False

    # -------------------------------------------------------------- JSON-RPC
    def _rpc(self, method: str, params):
        try:
            response = self._client.post(self._url, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
            body = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            # the URL can contain an API key, so it is never put in the message
            raise ChainError(f"could not reach the Ethereum node ({type(exc).__name__})") from None
        if not isinstance(body, dict) or "error" in body or "result" not in body:
            raise ChainError(f"the Ethereum node refused {method}")
        return body["result"]

    def _check_network(self):
        if not self._network_checked:
            actual = int(self._rpc("eth_chainId", []), 16)
            if actual != self.chain_id:
                raise ChainError(f"the Ethereum node is on chain {actual}, expected {self.chain_id}")
            self._network_checked = True

    def _call(self, data: str, words: int):
        self._check_network()
        result = _words(self._rpc("eth_call", [{"to": self.contract, "data": data}, "latest"]) or "0x")
        if len(result) != words:
            raise ChainError("unexpected answer from the contract: is CONTRACT_ADDRESS the new contract?")
        return result

    # -------------------------------------------------------------- contract reads
    def get_manuscript(self, cid: str, owner: str) -> Optional[ChainRecord]:
        doc_hash, commitment, timestamp = self._call(encode_call(SELECTOR_GET, cid, owner), 3)
        if int(timestamp, 16) == 0:
            return None
        return ChainRecord("0x" + doc_hash, "0x" + commitment, int(timestamp, 16))

    def is_reviewer_assigned(self, cid: str, owner: str, reviewer: str) -> bool:
        (flag,) = self._call(encode_call(SELECTOR_ASSIGNED, cid, owner, reviewer), 1)
        return int(flag, 16) == 1

    # -------------------------------------------------------------- transactions
    def _logs(self, tx_hash: str, topic: str):
        """Logs of this event, from OUR contract, in a transaction that succeeded."""
        self._check_network()
        receipt = None
        for attempt in range(self._retries):
            receipt = self._rpc("eth_getTransactionReceipt", [tx_hash])
            if receipt:
                break
            if attempt < self._retries - 1:
                time.sleep(self._delay)        # our node can be a block behind MetaMask's node
        if not receipt or int(receipt.get("status", "0x0"), 16) != 1:
            return []
        return [log for log in receipt["logs"]
                if log["address"].lower() == self.contract and log["topics"][0].lower() == topic]

    def tx_submitted(self, tx_hash: str, cid: str, owner: str, doc_hash: str, commitment: str) -> bool:
        for log in self._logs(tx_hash, TOPIC_SUBMITTED):
            words = _words(log["data"])
            if (log["topics"][1][-40:].lower() == owner.removeprefix("0x").lower()
                    and _string_at(log["data"], 0) == cid
                    and "0x" + words[1] == doc_hash.lower() and "0x" + words[2] == commitment.lower()):
                return True
        return False

    def tx_assigned(self, tx_hash: str, cid: str, owner: str, reviewer: str) -> bool:
        for log in self._logs(tx_hash, TOPIC_ASSIGNED):
            if (log["topics"][1][-40:].lower() == owner.removeprefix("0x").lower()
                    and log["topics"][2][-40:].lower() == reviewer.removeprefix("0x").lower()
                    and _string_at(log["data"], 0) == cid):
                return True
        return False
