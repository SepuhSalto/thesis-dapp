import { buildModule } from "@nomicfoundation/hardhat-ignition/modules";

export default buildModule("ManuscriptRegistryModule", (m) => {
  const registry = m.contract("ManuscriptRegistry");
  return { registry };
});