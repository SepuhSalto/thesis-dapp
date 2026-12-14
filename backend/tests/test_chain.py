import json

import httpx
import pytest

from app.chain import TOPIC_ASSIGNED, TOPIC_SUBMITTED, ChainError, RegistryClient, encode_call, SELECTOR_ASSIGNED

CONTRACT = "0x" + "cc" * 20
OWNER, REVIEWER = "0x" + "11" * 20, "0x" + "22" * 20
CID, TX = "bafyTESTcid", "0x" + "ab" * 32
DOC, COMMIT = "0x" + "aa" * 32, "0x" + "bb" * 32


def pad(address):
    return "0x" + "00" * 12 + address[2:]


def word(n):
    return format(n, "064x")


CID_TAIL = word(len(CID)) + CID.encode().hex().ljust(64, "0")
SUBMIT_DATA = "0x" + word(128) + DOC[2:] + COMMIT[2:] + word(1_700_000_000) + CID_TAIL
ASSIGN_DATA = "0x" + word(32) + CID_TAIL


def client(answers, chain_id=11155111, **kw):
    def handler(request):
        method = json.loads(request.content)["method"]
        result = hex(chain_id) if method == "eth_chainId" else answers.get(method)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": result})
    return RegistryClient("https://node.example/SECRETKEY", CONTRACT, 11155111, retry_delay=0,
                          client=httpx.Client(transport=httpx.MockTransport(handler)), **kw)


def receipt(topics, data, status="0x1", address=CONTRACT):
    return {"eth_getTransactionReceipt": {"status": status, "logs": [{"address": address, "topics": topics, "data": data}]}}


def test_call_data_matches_what_ethers_produces():
    assert encode_call(SELECTOR_ASSIGNED, CID, OWNER, REVIEWER) == (
        "0xc9a3d855" + word(96) + "00" * 12 + "11" * 20 + "00" * 12 + "22" * 20 + CID_TAIL)


def test_get_manuscript():
    r = client({"eth_call": "0x" + DOC[2:] + COMMIT[2:] + word(1_700_000_000)}).get_manuscript(CID, OWNER)
    assert (r.doc_hash, r.commitment, r.timestamp) == (DOC, COMMIT, 1_700_000_000)
    assert client({"eth_call": "0x" + "00" * 96}).get_manuscript(CID, OWNER) is None


def test_is_reviewer_assigned():
    assert client({"eth_call": "0x" + word(1)}).is_reviewer_assigned(CID, OWNER, REVIEWER) is True
    assert client({"eth_call": "0x" + word(0)}).is_reviewer_assigned(CID, OWNER, REVIEWER) is False


def test_submission_log_must_match_everything():
    c = client(receipt([TOPIC_SUBMITTED, pad(OWNER)], SUBMIT_DATA))
    assert c.tx_submitted(TX, CID, OWNER, DOC, COMMIT)
    assert not c.tx_submitted(TX, CID + "x", OWNER, DOC, COMMIT)
    assert not c.tx_submitted(TX, CID, REVIEWER, DOC, COMMIT)
    assert not c.tx_submitted(TX, CID, OWNER, COMMIT, COMMIT)
    assert not c.tx_submitted(TX, CID, OWNER, DOC, DOC)


def test_assignment_log_must_match_everything():
    c = client(receipt([TOPIC_ASSIGNED, pad(OWNER), pad(REVIEWER)], ASSIGN_DATA))
    assert c.tx_assigned(TX, CID, OWNER, REVIEWER)
    assert not c.tx_assigned(TX, CID, OWNER, OWNER)
    assert not c.tx_assigned(TX, CID, REVIEWER, REVIEWER)


def test_failed_foreign_or_missing_transactions_do_not_count():
    topics = [TOPIC_SUBMITTED, pad(OWNER)]
    assert not client(receipt(topics, SUBMIT_DATA, status="0x0")).tx_submitted(TX, CID, OWNER, DOC, COMMIT)
    assert not client(receipt(topics, SUBMIT_DATA, address=REVIEWER)).tx_submitted(TX, CID, OWNER, DOC, COMMIT)
    assert not client({}, receipt_retries=2).tx_submitted(TX, CID, OWNER, DOC, COMMIT)


def test_wrong_network_and_old_contract_are_errors():
    with pytest.raises(ChainError, match="chain 1,"):
        client({"eth_call": "0x"}, chain_id=1).get_manuscript(CID, OWNER)
    with pytest.raises(ChainError, match="new contract"):
        client({"eth_call": "0x"}).get_manuscript(CID, OWNER)


def test_errors_never_show_the_rpc_key():
    def broken(request):
        raise httpx.ConnectError("failed https://node.example/SECRETKEY")
    c = RegistryClient("https://node.example/SECRETKEY", CONTRACT, 1, client=httpx.Client(transport=httpx.MockTransport(broken)))
    with pytest.raises(ChainError) as err:
        c.get_manuscript(CID, OWNER)
    assert "SECRETKEY" not in str(err.value)


def test_missing_settings_are_reported():
    with pytest.raises(ChainError, match="SEPOLIA_RPC_URL"):
        RegistryClient("", "", 11155111)
