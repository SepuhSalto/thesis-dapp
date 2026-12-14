// Talks to MetaMask and the deployed ManuscriptRegistry contract on Sepolia.
import { BrowserProvider, Contract, getAddress } from "ethers";
import { api } from "./api";
import { sameAddress } from "./format";

const SEPOLIA_ID = 11155111n;
const SEPOLIA_HEX = "0xaa36a7";
export const CONTRACT_ADDRESS = import.meta.env.VITE_CONTRACT_ADDRESS;

// Human-readable ABI: only what the frontend calls, plus the custom errors so failures read well.
const ABI = [
  "function submitManuscript(string cid, bytes32 docHash, bytes32 commitment)",
  "function assignReviewer(string cid, address owner, address reviewer)",
  "function verifyManuscript(string cid, address owner, bytes32 docHash) view returns (bool isValid)",
  "function getManuscript(string cid, address owner) view returns (bytes32 docHash, bytes32 commitment, uint256 timestamp)",
  "error NotAdmin()",
  "error EmptyCid()",
  "error EmptyHash()",
  "error AlreadySubmitted()",
  "error NotFound()",
];

// Turn the many shapes of wallet/contract errors into one sentence for the user.
export function describeError(err) {
  if (err?.code === "ACTION_REJECTED" || err?.code === 4001) return "You rejected the request in MetaMask.";
  const name = err?.revert?.name;
  if (name === "AlreadySubmitted") return "Your wallet has already registered this CID.";
  if (name === "NotAdmin") return "Only the contract admin can do this.";
  if (name === "NotFound") return "This manuscript is not registered on the blockchain.";
  if (name === "EmptyCid") return "The CID is empty.";
  if (err?.code === "INSUFFICIENT_FUNDS") return "This wallet has no Sepolia ETH for the transaction fee.";
  return err?.shortMessage || err?.message || "Wallet request failed.";
}

async function getProvider() {
  if (!window.ethereum) throw new Error("MetaMask was not found. Install the extension and reload the page.");
  if (!CONTRACT_ADDRESS) throw new Error("VITE_CONTRACT_ADDRESS is not set. See frontend/.env.");
  let provider = new BrowserProvider(window.ethereum);
  const { chainId } = await provider.getNetwork();
  if (chainId !== SEPOLIA_ID) {
    try {
      await window.ethereum.request({ method: "wallet_switchEthereumChain", params: [{ chainId: SEPOLIA_HEX }] });
    } catch {
      throw new Error("Please switch MetaMask to the Sepolia test network.");
    }
    provider = new BrowserProvider(window.ethereum); // the old one is bound to the previous network
  }
  return provider;
}

async function getSigner() {
  const provider = await getProvider();
  await provider.send("eth_requestAccounts", []);
  return provider.getSigner();
}

// Writes CID, package hash and commitment to the contract. The commitment only works for the wallet that
// was linked at upload time, so a different MetaMask account is refused before any fee is paid.
async function anchorOnChain(m) {
  try {
    const signer = await getSigner();
    const from = await signer.getAddress();
    if (!sameAddress(from, m.owner_wallet)) {
      throw new Error(`Switch MetaMask to ${m.owner_wallet}: this manuscript was uploaded for that wallet.`);
    }
    const contract = new Contract(CONTRACT_ADDRESS, ABI, signer);
    const tx = await contract.submitManuscript(m.cid, m.doc_hash, m.commitment);
    remember(m.cid, tx.hash);
    await tx.wait();
    return { txHash: tx.hash, from };
  } catch (err) {
    throw new Error(describeError(err), { cause: err });
  }
}

// A sent transaction is remembered until the backend has recorded it. If the tab closes or the backend is
// down in between, the next try continues with the same transaction (the contract refuses a second one).
const txKey = (cid) => `pending_tx_${cid}`;
function remember(cid, hash) { try { localStorage.setItem(txKey(cid), hash); } catch { /* storage unavailable */ } }
function forget(cid) { try { localStorage.removeItem(txKey(cid)); } catch { /* storage unavailable */ } }
function recall(cid) { try { return localStorage.getItem(txKey(cid)); } catch { return null; } }

async function finishEarlierTx(m) {
  const hash = recall(m.cid);
  if (!hash) return null;
  const provider = await getProvider();
  const receipt = await provider.waitForTransaction(hash, 1, 60_000).catch(() => null);
  if (receipt?.status === 1) return { txHash: hash, from: receipt.from };
  if (receipt) forget(m.cid); // it failed on the blockchain: a new one may be sent
  else if (await provider.getTransaction(hash)) throw new Error("The earlier transaction is still waiting. Try again in a minute.");
  else forget(m.cid);         // it was dropped
  return null;
}

// Anchor on-chain, then tell the backend which transaction it was (the backend checks it on the chain too).
export async function anchorAndRecord(manuscript) {
  const result = (await finishEarlierTx(manuscript)) || (await anchorOnChain(manuscript));
  const updated = await api(`/api/manuscripts/${manuscript.cid}/anchor`, { method: "POST", json: { tx_hash: result.txHash } });
  forget(manuscript.cid);
  return { manuscript: updated, from: result.from };
}

// Reads the contract (free, no transaction) and compares with this hash.
async function verifyOnChain(cid, owner, docHash) {
  try {
    const provider = await getProvider();
    const contract = new Contract(CONTRACT_ADDRESS, ABI, provider);
    const [, , timestamp] = await contract.getManuscript(cid, owner);
    if (timestamp === 0n) return { registered: false, valid: false };
    const valid = await contract.verifyManuscript(cid, owner, docHash);
    return { registered: true, valid, timestamp: Number(timestamp) };
  } catch (err) {
    throw new Error(describeError(err), { cause: err });
  }
}

// Writes assignReviewer(cid, owner, reviewer) to the contract. Only the contract admin's wallet may do this.
export async function assignOnChain(m, reviewerAddress) {
  try {
    const signer = await getSigner();
    const contract = new Contract(CONTRACT_ADDRESS, ABI, signer);
    const tx = await contract.assignReviewer(m.cid, m.owner_wallet, reviewerAddress);
    await tx.wait();
    return { txHash: tx.hash, from: await signer.getAddress() };
  } catch (err) {
    throw new Error(describeError(err), { cause: err });
  }
}

// Asks MetaMask which account the user wants to use and returns its (checksummed) address.
export async function connectAccount() {
  try {
    const provider = await getProvider();
    const accounts = await provider.send("eth_requestAccounts", []);
    return getAddress(accounts[0]);
  } catch (err) {
    throw new Error(describeError(err), { cause: err });
  }
}

async function sha256Hex(buffer) {
  const digest = await crypto.subtle.digest("SHA-256", buffer);
  return "0x" + [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// The proof-of-integrity check from the proposal: download the encrypted package, hash it in the
// browser, and ask the smart contract whether that hash is the one the researcher registered.
export async function checkIntegrity(manuscript) {
  const res = await api(`/api/manuscripts/${manuscript.cid}/package`, { raw: true });
  const hash = await sha256Hex(await res.arrayBuffer());
  const chain = await verifyOnChain(manuscript.cid, manuscript.owner_wallet, hash);
  if (!chain.registered) return { ok: false, reason: "not_registered", hash };
  return { ok: chain.valid, reason: chain.valid ? "valid" : "mismatch", hash, timestamp: chain.timestamp };
}

// Downloads the author's proof-of-priority receipt as a JSON file.
export async function saveReceipt(manuscript) {
  const receipt = await api(`/api/manuscripts/${manuscript.cid}/receipt`);
  const url = URL.createObjectURL(new Blob([JSON.stringify(receipt, null, 2)], { type: "application/json" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = `receipt-${manuscript.cid.slice(-8)}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
