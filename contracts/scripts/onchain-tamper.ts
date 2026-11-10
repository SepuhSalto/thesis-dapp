// Scenario 2 on the real contract: does verifyManuscript() reject every tampered version?
//
// 1. In the backend folder:   python -m benchmarks.security_tests      (writes tamper_hashes.json)
// 2. Here, on Sepolia:        BENCH_NETWORK=sepolia npx hardhat run scripts/onchain-tamper.ts
//    Local dry run:           npx hardhat run scripts/onchain-tamper.ts
//
// It registers the original package hash on-chain (one transaction), then asks the contract whether the
// hash of each modified package matches. Expected: true for the original, false for every modification.
// Optional: TAMPER_JSON=path, CONTRACT_ADDRESS=0x...

import { network } from "hardhat";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";

const connection = await network.create(process.env.BENCH_NETWORK);
const { ethers } = connection;
const chainId = (await ethers.provider.getNetwork()).chainId;

const jsonPath = process.env.TAMPER_JSON ?? "../backend/benchmarks/results/tamper_hashes.json";
if (!existsSync(jsonPath)) throw new Error(`${jsonPath} not found. Run the Python security tests first.`);
const { original_hash, variants } = JSON.parse(readFileSync(jsonPath, "utf8")) as {
  original_hash: string; variants: { name: string; hash: string }[];
};

async function getRegistry() {
  const file = `ignition/deployments/chain-${chainId}/deployed_addresses.json`;
  let address = process.env.CONTRACT_ADDRESS;
  if (!address && existsSync(file)) {
    address = JSON.parse(readFileSync(file, "utf8"))["ManuscriptRegistryModule#ManuscriptRegistry"];
  }
  if (address) return ethers.getContractAt("ManuscriptRegistry", address);
  if (chainId === 31337n) return ethers.deployContract("ManuscriptRegistry");
  throw new Error(`No deployment found for chain ${chainId}. Deploy first or set CONTRACT_ADDRESS.`);
}
const registry = await getRegistry();

const BASE32 = "abcdefghijklmnopqrstuvwxyz234567";
const cid = "bafybei" + Array.from(ethers.randomBytes(52), (b) => BASE32[b % 32]).join("");

console.log(`Network: ${connection.networkName} (chain ${chainId})  Contract: ${await registry.getAddress()}`);
console.log(`Registering original hash ${original_hash.slice(0, 18)}... under CID ${cid}`);
const receipt = await (await registry.submitManuscript(cid, original_hash)).wait();
console.log(`Transaction: ${receipt!.hash}\n`);

const rows: { name: string; expected: boolean; got: boolean }[] = [];
rows.push({ name: "original (untouched) package", expected: true, got: await registry.verifyManuscript(cid, original_hash) });
for (const v of variants) {
  rows.push({ name: v.name, expected: false, got: await registry.verifyManuscript(cid, v.hash) });
}
rows.push({ name: "original hash under a CID that was never registered", expected: false,
            got: await registry.verifyManuscript(cid + "x", original_hash) });

const lines = [
  "| Case | Contract answer | Expected | Result |",
  "|---|---|---|---|",
  ...rows.map((r) => `| ${r.name} | ${r.got} | ${r.expected} | ${r.got === r.expected ? "PASS" : "FAIL"} |`),
];
const allPass = rows.every((r) => r.got === r.expected);
const report = `${lines.join("\n")}\n\n**Overall: ${allPass ? "ALL PASSED" : "FAILURES PRESENT"}**\nRegistration transaction: ${receipt!.hash}\n`;
console.log(report);

mkdirSync("benchmark-results", { recursive: true });
const stamp = new Date().toISOString().replace(/[:.]/g, "-");
writeFileSync(`benchmark-results/tamper-${connection.networkName}-${stamp}.md`, report);
if (!allPass) process.exitCode = 1;