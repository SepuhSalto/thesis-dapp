import { buildModule } from "@nomicfoundation/hardhat-ignition/modules";

// A new module name, so the record of the first Sepolia deployment is kept next to this one.
export default buildModule("ManuscriptRegistryV2Module", (m) => {
  const registry = m.contract("ManuscriptRegistry");
  return { registry };
});
