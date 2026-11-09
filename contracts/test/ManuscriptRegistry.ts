import { expect } from "chai";
import { network } from "hardhat";
import { sha256, toUtf8Bytes } from "ethers";

const { ethers } = await network.create();

const CID = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";
const HASH = sha256(toUtf8Bytes("encrypted package v1"));
const TAMPERED_HASH = sha256(toUtf8Bytes("encrypted package v1 (modified)"));

async function deploy() {
  // the first signer deploys, so it becomes the admin
  const [admin, researcher, reviewer, stranger] = await ethers.getSigners();
  const registry = await ethers.deployContract("ManuscriptRegistry");
  return { registry, admin, researcher, reviewer, stranger };
}

describe("ManuscriptRegistry", function () {
  describe("submitManuscript", function () {
    it("records owner, hash and timestamp, and emits an event", async function () {
      const { registry, researcher } = await deploy();

      await expect(registry.connect(researcher).submitManuscript(CID, HASH))
        .to.emit(registry, "ManuscriptSubmitted");

      const [owner, docHash, timestamp] = await registry.getManuscript(CID);
      expect(owner).to.equal(researcher.address);
      expect(docHash).to.equal(HASH);
      expect(timestamp).to.be.greaterThan(0n);
    });

    it("rejects a CID that was already recorded (first submitter wins)", async function () {
      const { registry, researcher, stranger } = await deploy();
      await registry.connect(researcher).submitManuscript(CID, HASH);

      await expect(
        registry.connect(stranger).submitManuscript(CID, TAMPERED_HASH),
      ).to.be.revertedWithCustomError(registry, "AlreadySubmitted");

      // the original record is untouched
      const [owner, docHash] = await registry.getManuscript(CID);
      expect(owner).to.equal(researcher.address);
      expect(docHash).to.equal(HASH);
    });

    it("rejects an empty CID", async function () {
      const { registry, researcher } = await deploy();
      await expect(
        registry.connect(researcher).submitManuscript("", HASH),
      ).to.be.revertedWithCustomError(registry, "EmptyCid");
    });
  });

  describe("verifyManuscript", function () {
    it("returns true for the recorded hash", async function () {
      const { registry, researcher } = await deploy();
      await registry.connect(researcher).submitManuscript(CID, HASH);
      expect(await registry.verifyManuscript(CID, HASH)).to.equal(true);
    });

    it("returns false for a modified hash (tamper detection)", async function () {
      const { registry, researcher } = await deploy();
      await registry.connect(researcher).submitManuscript(CID, HASH);
      expect(await registry.verifyManuscript(CID, TAMPERED_HASH)).to.equal(false);
    });

    it("returns false for an unknown CID", async function () {
      const { registry } = await deploy();
      expect(await registry.verifyManuscript(CID, HASH)).to.equal(false);
    });
  });

  describe("assignReviewer", function () {
    it("lets the admin assign a reviewer and emits an event", async function () {
      const { registry, researcher, reviewer } = await deploy();
      await registry.connect(researcher).submitManuscript(CID, HASH);

      await expect(registry.assignReviewer(CID, reviewer.address))
        .to.emit(registry, "ReviewerAssigned")
        .withArgs(CID, reviewer.address);

      expect(await registry.isReviewerAssigned(CID, reviewer.address)).to.equal(true);
    });

    it("rejects anyone who is not the admin", async function () {
      const { registry, researcher, reviewer, stranger } = await deploy();
      await registry.connect(researcher).submitManuscript(CID, HASH);

      await expect(
        registry.connect(stranger).assignReviewer(CID, reviewer.address),
      ).to.be.revertedWithCustomError(registry, "NotAdmin");
    });

    it("rejects assignment to a CID that was never submitted", async function () {
      const { registry, reviewer } = await deploy();
      await expect(
        registry.assignReviewer(CID, reviewer.address),
      ).to.be.revertedWithCustomError(registry, "NotFound");
    });
  });
});