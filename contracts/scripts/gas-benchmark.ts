// Gas measurements for the three contract functions in the proposal (Table 7.6).
//
//   On Sepolia (10 runs each, costs a little test ETH):
//       BENCH_NETWORK=sepolia npx hardhat run scripts/gas-benchmark.ts
//   Dry run on a local simulated chain (deploys a fresh contract, free):
//       npx hardhat run scripts/gas-benchmark.ts
//
// Optional: RUNS=10 (default), CONTRACT_ADDRESS=0x... (default: read from the Ignition deployment).

import { network } from "hardhat";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";

const RUNS = Number(process.env.RUNS ?? 10);
const connection = await network.create(process.env.BENCH_NETWORK);
const { ethers } = connection;

const [admin] = await ethers.getSigners();
const chainId = (await ethers.provider.getNetwork()).chainId;

// ---- find (or, on a local chain only, deploy) the contract -----------------------------------
async function getRegistry() {
  const fromEnv = process.env.CONTRACT_ADDRESS;
  const file = `ignition/deployments/chain-${chainId}/deployed_addresses.json`;
  let address = fromEnv;
  if (!address && existsSync(file)) {
    address = JSON.parse(readFileSync(file, "utf8"))["ManuscriptRegistryModule#ManuscriptRegistry"];
  }
  if (address) return ethers.getContractAt("ManuscriptRegistry", address);
  if (chainId === 31337n) return ethers.deployContract("ManuscriptRegistry");
  throw new Error(`No deployment found for chain ${chainId}. Deploy first or set CONTRACT_ADDRESS.`);
}
const registry = await getRegistry();
const registryAddress = await registry.getAddress();

if ((await registry.admin()).toLowerCase() !== admin.address.toLowerCase()) {
  throw new Error(`The configured account ${admin.address} is not the contract admin, so assignReviewer would fail.`);
}

console.log(`Network: ${connection.networkName} (chain ${chainId})`);
console.log(`Contract: ${registryAddress}`);
console.log(`Account:  ${admin.address}`);
console.log(`Runs per function: ${RUNS}\n`);

// ---- helpers ---------------------------------------------------------------------------------
const BASE32 = "abcdefghijklmnopqrstuvwxyz234567";
function randomCid(): string {          // same shape and length (59 chars) as a real CIDv1 from Pinata
  const bytes = ethers.randomBytes(52);
  return "bafybei" + Array.from(bytes, (b) => BASE32[b % 32]).join("");
}
const mean = (xs: number[]) => xs.reduce((a, b) => a + b, 0) / xs.length;
const std = (xs: number[]) =>
  xs.length < 2 ? 0 : Math.sqrt(xs.reduce((a, x) => a + (x - mean(xs)) ** 2, 0) / (xs.length - 1));

type Sample = { gasUsed: number; gasPriceGwei: number; feeGwei: number; txHash?: string };
const submit: Sample[] = [];
const assign: Sample[] = [];
const verify: number[] = [];

function toSample(receipt: any): Sample {
  return {
    gasUsed: Number(receipt.gasUsed),
    gasPriceGwei: Number(receipt.gasPrice) / 1e9,
    feeGwei: Number(receipt.fee) / 1e9,        // gasUsed x price, in Gwei
    txHash: receipt.hash,
  };
}

// ---- the runs --------------------------------------------------------------------------------
for (let i = 1; i <= RUNS; i++) {
  const cid = randomCid();
  const docHash = ethers.sha256(ethers.randomBytes(32));

  const r1 = await (await registry.submitManuscript(cid, docHash)).wait();
  submit.push(toSample(r1));

  // a new reviewer address every time, so each run pays for a fresh storage slot (the realistic cost)
  const reviewer = ethers.Wallet.createRandom().address;
  const r2 = await (await registry.assignReviewer(cid, reviewer)).wait();
  assign.push(toSample(r2));

  // verifyManuscript is a read-only call: no fee. estimateGas shows what it would cost inside a transaction.
  const ok = await registry.verifyManuscript(cid, docHash);
  const bad = await registry.verifyManuscript(cid, ethers.sha256(ethers.randomBytes(32)));
  if (ok !== true || bad !== false) throw new Error("verifyManuscript returned an unexpected answer");
  verify.push(Number(await registry.verifyManuscript.estimateGas(cid, docHash)));

  console.log(`run ${i}/${RUNS}: submit ${submit[i - 1].gasUsed} gas, assign ${assign[i - 1].gasUsed} gas, verify (estimate) ${verify[i - 1]} gas`);
}

// ---- report ----------------------------------------------------------------------------------
function row(name: string, xs: Sample[]) {
  const g = xs.map((x) => x.gasUsed);
  const p = xs.map((x) => x.gasPriceGwei);
  const f = xs.map((x) => x.feeGwei);
  return `| ${name} | ${mean(g).toFixed(0)} ± ${std(g).toFixed(0)} | ${mean(p).toFixed(6)} | ${mean(f).toFixed(2)} ± ${std(f).toFixed(2)} |`;
}
const table = [
  `| Function | Gas used (mean ± std) | Gas price (Gwei, mean) | Fee (Gwei, mean ± std) |`,
  `|---|---|---|---|`,
  row("submitManuscript()", submit),
  row("assignReviewer()", assign),
  `| verifyManuscript() (eth_call) | 0 (read-only, no transaction) | - | 0 |`,
].join("\n");
const note =
  `verifyManuscript() via eth_call costs nothing. If the same code ran inside a transaction it would use about ` +
  `${mean(verify).toFixed(0)} gas (estimateGas, includes the 21000 base cost).`;
console.log(`\n${table}\n\n${note}`);

mkdirSync("benchmark-results", { recursive: true });
const stamp = new Date().toISOString().replace(/[:.]/g, "-");
const out = `benchmark-results/gas-${connection.networkName}-${stamp}`;
writeFileSync(`${out}.json`, JSON.stringify({
  network: connection.networkName, chainId: Number(chainId), contract: registryAddress, runs: RUNS,
  submitManuscript: submit, assignReviewer: assign, verifyManuscriptEstimateGas: verify,
}, (_k, v) => (typeof v === "bigint" ? v.toString() : v), 2));
writeFileSync(`${out}.md`, `${table}\n\n${note}\n`);
console.log(`\nSaved: ${out}.json / .md`);