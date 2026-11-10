// Talks to MetaMask and the deployed ManuscriptRegistry contract on Sepolia.
import { BrowserProvider, Contract, getAddress } from "ethers";
import { api } from "./api";

const SEPOLIA_ID = 11155111n;
const SEPOLIA_HEX = "0xaa36a7";
export const CONTRACT_ADDRESS = import.meta.env.VITE_CONTRACT_ADDRESS;

// Human-readable ABI: only what the frontend calls, plus the custom errors so failures read well.
const ABI = [
  "function submitManuscript(string cid, bytes32 docHash)",
  "function assignReviewer(string cid, address reviewer)",
  "function verifyManuscript(string cid, bytes32 docHash) view returns (bool isValid)",
  "function getManuscript(string cid) view returns (address owner, bytes32 docHash, uint256 timestamp)",
  "function isReviewerAssigned(string cid, address reviewer) view returns (bool)",
  "error NotAdmin()",
  "error EmptyCid()",
  "error AlreadySubmitted()",
  "error NotFound()",
];

// Turn the many shapes of wallet/contract errors into one sentence for the user.
export function describeError(err) {
  if (err?.code === "ACTION_REJECTED" || err?.code === 4001) return "You rejected the request in MetaMask.";
  const name = err?.revert?.name;
  if (name === "AlreadySubmitted") return "This CID is already registered on the blockchain.";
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

// Writes the CID and SHA-256 hash to the contract. Returns the transaction hash and the signing wallet.
export async function anchorOnChain(cid, docHash) {
  try {
    const signer = await getSigner();
    const contract = new Contract(CONTRACT_ADDRESS, ABI, signer);
    const tx = await contract.submitManuscript(cid, docHash);
    await tx.wait();
    return { txHash: tx.hash, from: await signer.getAddress() };
  } catch (err) {
    throw new Error(describeError(err));
  }
}

// Anchor on-chain, then tell the backend which transaction it was.
export async function anchorAndRecord(manuscript) {
  const result = await anchorOnChain(manuscript.cid, manuscript.doc_hash);
  const updated = await api(`/api/manuscripts/${manuscript.cid}/anchor`, { method: "POST", json: { tx_hash: result.txHash } });
  return { manuscript: updated, from: result.from };
}

// Reads the contract (free, no transaction) and compares with the hash the backend has.
export async function verifyOnChain(cid, docHash) {
  try {
    const provider = await getProvider();
    const contract = new Contract(CONTRACT_ADDRESS, ABI, provider);
    const [owner, , timestamp] = await contract.getManuscript(cid);
    if (timestamp === 0n) return { registered: false, valid: false };
    const valid = await contract.verifyManuscript(cid, docHash);
    return { registered: true, valid, owner, timestamp: Number(timestamp) };
  } catch (err) {
    throw new Error(describeError(err));
  }
}

// Writes assignReviewer(cid, reviewer) to the contract. Only the contract admin's wallet may do this.
export async function assignOnChain(cid, reviewerAddress) {
  try {
    const signer = await getSigner();
    const contract = new Contract(CONTRACT_ADDRESS, ABI, signer);
    const tx = await contract.assignReviewer(cid, reviewerAddress);
    await tx.wait();
    return { txHash: tx.hash, from: await signer.getAddress() };
  } catch (err) {
    throw new Error(describeError(err));
  }
}

// Asks MetaMask which account the user wants to use and returns its (checksummed) address.
export async function connectAccount() {
  try {
    const provider = await getProvider();
    const accounts = await provider.send("eth_requestAccounts", []);
    return getAddress(accounts[0]);
  } catch (err) {
    throw new Error(describeError(err));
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
  const chain = await verifyOnChain(manuscript.cid, hash);
  if (!chain.registered) return { ok: false, reason: "not_registered", hash };
  return { ok: chain.valid, reason: chain.valid ? "valid" : "mismatch", hash, timestamp: chain.timestamp };
}