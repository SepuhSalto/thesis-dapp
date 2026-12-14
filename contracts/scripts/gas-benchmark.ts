// Gas and time measurements for the three contract functions in the proposal (Table 7.6 and the
// "time to record the timestamp" KPI).
//
//   On Sepolia (costs a little test ETH, takes about 30 s per run):
//       BENCH_NETWORK=sepolia RUNS=30 npx hardhat --build-profile production run scripts/gas-benchmark.ts
//   Dry run on a local simulated chain (deploys a fresh contract, free; times there mean nothing):
//       npx hardhat --build-profile production run scripts/gas-benchmark.ts
//   The same under another set of Ethereum rules:  HARDFORK=amsterdam npx hardhat ... (local only)
//
// Time = from "send" until the receipt is seen (1 confirmation), polled every 0.5 s. No MetaMask click included.
// Gas used is the result that matters. The gas PRICE on a testnet is mostly the wallet's default tip, so the
// measured fee says nothing about real cost; the last table uses fixed reference prices instead.
//
// Optional: RUNS=10 (default), CONTRACT_ADDRESS=0x... (default: read from the Ignition deployment).

import { network } from "hardhat";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";

const RUNS = Number(process.env.RUNS ?? 10);
const HARDFORK = process.env.HARDFORK;
if (HARDFORK && process.env.BENCH_NETWORK) throw new Error("HARDFORK only works on the local chain.");
const connection = await network.create(
  HARDFORK ? { network: "default", override: { hardfork: HARDFORK } as any } : process.env.BENCH_NETWORK);
const { ethers } = connection;

const [admin] = await ethers.getSigners();
const chainId = (await ethers.provider.getNetwork()).chainId;

// ---- find (or, on a local chain only, deploy) the contract -----------------------------------
async function getRegistry() {
  const fromEnv = process.env.CONTRACT_ADDRESS;
  const file = `ignition/deployments/chain-${chainId}/deployed_addresses.json`;
  let address = fromEnv;
  if (!address && existsSync(file)) {
    address = JSON.parse(readFileSync(file, "utf8"))["ManuscriptRegistryV2Module#ManuscriptRegistry"];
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

const REFERENCE_GWEI = [1, 10, 30];
type Sample = { gasUsed: number; gasPriceGwei: number; feeGwei: number; sendMs: number; confirmMs: number;
                blockNumber: number; blockTimestamp: number; txHash: string };
const submit: Sample[] = [];
const assign: Sample[] = [];
const verify: number[] = [];
const verifyMs: number[] = [];

// The RPC provider has many servers and some are a few seconds behind. Such a server may not know the record of the
// last block yet (NotFound), or may still count the last transaction (MetaMask "smart accounts" may have only one
// waiting). In both cases nothing was sent, so it is safe to wait and try again. Any other error stops the script.
class Behind extends Error {}
const NOT_FOUND = registry.interface.getError("NotFound")!.selector;
let retries = 0;
async function untilCaughtUp<T>(action: () => Promise<T>): Promise<T> {
  for (let attempt = 1; ; attempt++) {
    try {
      return await action();
    } catch (error: any) {
      const message = String(error?.message);
      const behind = error instanceof Behind || error?.data === NOT_FOUND || message.includes("NotFound()") ||
        message.includes("in-flight transaction limit");
      if (!behind || attempt >= 20) throw error;
      retries++;
      console.log(`  server is a little behind, trying again in 3 s (attempt ${attempt})`);
      await new Promise((r) => setTimeout(r, 3000));
    }
  }
}

async function measure(send: () => Promise<any>): Promise<Sample> {
  let t0 = performance.now();
  const tx = await untilCaughtUp(() => {
    t0 = performance.now();                                 // restarted on every try: waiting is not measured
    return send();                                          // signed and accepted by the node
  });
  const t1 = performance.now();
  let receipt = null;
  while (!(receipt = await ethers.provider.getTransactionReceipt(tx.hash))) {
    if (performance.now() - t0 > 600_000) throw new Error(`no receipt after 10 minutes: ${tx.hash}`);
    await new Promise((r) => setTimeout(r, 500));
  }
  const t2 = performance.now();
  if (receipt.status !== 1) throw new Error(`transaction failed: ${tx.hash}`);
  const blockNumber = receipt.blockNumber;
  const block = await untilCaughtUp(async () => {
    const found = await ethers.provider.getBlock(blockNumber);
    if (!found) throw new Behind("block not known yet");
    return found;
  });
  return {
    sendMs: t1 - t0,
    confirmMs: t2 - t0,
    blockNumber: receipt.blockNumber,
    blockTimestamp: block.timestamp,
    gasUsed: Number(receipt.gasUsed),
    gasPriceGwei: Number(receipt.gasPrice) / 1e9,
    feeGwei: Number(receipt.fee) / 1e9,        // gasUsed x price, in Gwei
    txHash: receipt.hash,
  };
}

// ---- the runs --------------------------------------------------------------------------------
// Every finished run is saved, so the same command continues after a crash (not on a local chain, which starts empty).
const partialFile = `benchmark-results/gas-${connection.networkName}-unfinished.json`;
const canResume = chainId !== 31337n;
let sessions = 1;
if (canResume && existsSync(partialFile)) {
  const saved = JSON.parse(readFileSync(partialFile, "utf8"));
  if (saved.contract === registryAddress && saved.runs === RUNS) {
    submit.push(...saved.submit); assign.push(...saved.assign); verify.push(...saved.verify); verifyMs.push(...saved.verifyMs);
    sessions = saved.sessions + 1;
    retries = saved.retries;
    console.log(`Continuing: ${submit.length} finished runs found in ${partialFile}\n`);
  }
}
mkdirSync("benchmark-results", { recursive: true });

for (let i = submit.length + 1; i <= RUNS; i++) {
  const cid = randomCid();
  const docHash = ethers.sha256(ethers.randomBytes(32));

  const commitment = ethers.sha256(ethers.randomBytes(32));
  const submitted = await measure(() => registry.submitManuscript(cid, docHash, commitment));

  // a new reviewer address every time, so each run pays for a fresh storage slot (the realistic cost)
  const reviewer = ethers.Wallet.createRandom().address;
  const assigned = await measure(() => registry.assignReviewer(cid, admin.address, reviewer));

  // verifyManuscript is a read-only call: no fee. estimateGas shows what it would cost inside a transaction.
  let verifiedMs = 0;
  await untilCaughtUp(async () => {
    const v0 = performance.now();
    const ok = await registry.verifyManuscript(cid, admin.address, docHash);
    verifiedMs = performance.now() - v0;
    if (!ok) throw new Behind("verifyManuscript does not see the new record yet");
  });
  const bad = await registry.verifyManuscript(cid, admin.address, ethers.sha256(ethers.randomBytes(32)));
  if (bad !== false) throw new Error("verifyManuscript returned an unexpected answer");
  const verifyGas = Number(await registry.verifyManuscript.estimateGas(cid, admin.address, docHash));

  submit.push(submitted); assign.push(assigned); verify.push(verifyGas); verifyMs.push(verifiedMs);
  if (canResume) writeFileSync(partialFile, JSON.stringify({ contract: registryAddress, runs: RUNS, sessions, retries, submit, assign, verify, verifyMs }));

  console.log(`run ${i}/${RUNS}: submit ${submit[i - 1].gasUsed} gas, assign ${assign[i - 1].gasUsed} gas, verify (estimate) ${verify[i - 1]} gas, ` +
    `recorded in ${(submit[i - 1].confirmMs / 1000).toFixed(1)} s`);
}

// ---- report ----------------------------------------------------------------------------------
function row(name: string, xs: Sample[]) {
  const g = xs.map((x) => x.gasUsed);
  const c = xs.map((x) => x.confirmMs / 1000);
  const s = xs.map((x) => x.sendMs / 1000);
  return `| ${name} | ${mean(g).toFixed(0)} ± ${std(g).toFixed(0)} | ${mean(s).toFixed(2)} ± ${std(s).toFixed(2)} | ` +
    `${mean(c).toFixed(2)} ± ${std(c).toFixed(2)} | ${Math.min(...c).toFixed(2)} - ${Math.max(...c).toFixed(2)} |`;
}
const price = (name: string, xs: Sample[]) =>
  `| ${name} | ${REFERENCE_GWEI.map((p) => (mean(xs.map((x) => x.gasUsed)) * p).toFixed(0)).join(" | ")} |`;
const prices = [...submit, ...assign].map((x) => x.gasPriceGwei);
const table = [
  `| Function | Gas used (mean ± std) | Accepted by node (s) | Recorded in a block (s, mean ± std) | Min - max (s) |`,
  `|---|---|---|---|---|`,
  row("submitManuscript()", submit),
  row("assignReviewer()", assign),
  `| verifyManuscript() (eth_call) | 0 (read-only, no transaction) | - | ${(mean(verifyMs) / 1000).toFixed(2)} ± ${(std(verifyMs) / 1000).toFixed(2)} (answer, no block) | - |`,
  ``,
  `| Fee in Gwei at a fixed gas price of | ${REFERENCE_GWEI.map((p) => `${p} Gwei`).join(" | ")} |`,
  `|---|${REFERENCE_GWEI.map(() => "---").join("|")}|`,
  price("submitManuscript()", submit),
  price("assignReviewer()", assign),
].join("\n");
const note =
  `verifyManuscript() via eth_call costs nothing. If the same code ran inside a transaction it would use about ` +
  `${mean(verify).toFixed(0)} gas (estimateGas, includes the base cost of a transaction).\n\n` +
  `Network: ${connection.networkName}, chain ${chainId}, blocks ${submit[0].blockNumber} to ${assign[assign.length - 1].blockNumber}` +
  `${HARDFORK ? `, rules: ${HARDFORK}` : ""}. Runs: ${RUNS}. Gas price really paid: ${Math.min(...prices).toFixed(6)} to ` +
  `${Math.max(...prices).toFixed(6)} Gwei (testnet value, not a real cost).`;
console.log(`\n${table}\n\n${note}`);

const stamp = new Date().toISOString().replace(/[:.]/g, "-");
const out = `benchmark-results/gas-${connection.networkName}${HARDFORK ? `-${HARDFORK}` : ""}-${stamp}`;
writeFileSync(`${out}.json`, JSON.stringify({
  network: connection.networkName, chainId: Number(chainId), contract: registryAddress, runs: RUNS, sessions, retries, hardfork: HARDFORK ?? null,
  submitManuscript: submit, assignReviewer: assign, verifyManuscriptEstimateGas: verify, verifyManuscriptMs: verifyMs,
}, (_k, v) => (typeof v === "bigint" ? v.toString() : v), 2));
writeFileSync(`${out}.md`, `${table}\n\n${note}\n`);
console.log(`\nSaved: ${out}.json / .md`);
if (canResume) rmSync(partialFile, { force: true });
