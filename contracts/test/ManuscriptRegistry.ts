import { expect } from "chai";
import { network } from "hardhat";
import { concat, randomBytes, sha256, toUtf8Bytes, ZeroHash } from "ethers";

const { ethers } = await network.create();

const CID = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";
const HASH = sha256(toUtf8Bytes("encrypted package v1"));
const TAMPERED_HASH = sha256(toUtf8Bytes("encrypted package v1 (modified)"));
const PDF = toUtf8Bytes("%PDF-1.7 the original manuscript");
const SECRET = randomBytes(32);

// same formula as backend/app/priority.py
const commit = (owner: string, secret: Uint8Array, pdf: Uint8Array) =>
  sha256(concat([toUtf8Bytes("THESIS-PRIORITY-V1"), owner, secret, sha256(pdf)]));

async function deploy() {
  // the first signer deploys, so it becomes the admin
  const [admin, researcher, reviewer, stranger] = await ethers.getSigners();
  const registry = await ethers.deployContract("ManuscriptRegistry");
  const commitment = commit(researcher.address, SECRET, PDF);
  return { registry, admin, researcher, reviewer, stranger, commitment };
}

describe("ManuscriptRegistry", function () {
  describe("submitManuscript", function () {
    it("records hash, commitment and timestamp for the sender, and emits an event", async function () {
      const { registry, researcher, commitment } = await deploy();
      await expect(registry.connect(researcher).submitManuscript(CID, HASH, commitment))
        .to.emit(registry, "ManuscriptSubmitted");

      const [docHash, storedCommitment, timestamp] = await registry.getManuscript(CID, researcher.address);
      expect(docHash).to.equal(HASH);
      expect(storedCommitment).to.equal(commitment);
      expect(timestamp).to.be.greaterThan(0n);
    });

    it("does not let a wallet overwrite its own record", async function () {
      const { registry, researcher, commitment } = await deploy();
      await registry.connect(researcher).submitManuscript(CID, HASH, commitment);
      await expect(
        registry.connect(researcher).submitManuscript(CID, TAMPERED_HASH, commitment),
      ).to.be.revertedWithCustomError(registry, "AlreadySubmitted");
      expect((await registry.getManuscript(CID, researcher.address))[0]).to.equal(HASH);
    });

    it("rejects an empty CID, hash or commitment", async function () {
      const { registry, researcher, commitment } = await deploy();
      const r = registry.connect(researcher);
      await expect(r.submitManuscript("", HASH, commitment)).to.be.revertedWithCustomError(registry, "EmptyCid");
      await expect(r.submitManuscript(CID, ZeroHash, commitment)).to.be.revertedWithCustomError(registry, "EmptyHash");
      await expect(r.submitManuscript(CID, HASH, ZeroHash)).to.be.revertedWithCustomError(registry, "EmptyHash");
    });
  });

  describe("stolen priority", function () {
    it("a thief who registers the CID first cannot block the author", async function () {
      const { registry, researcher, stranger, commitment } = await deploy();
      await registry.connect(stranger).submitManuscript(CID, HASH, sha256(toUtf8Bytes("junk")));
      await registry.connect(researcher).submitManuscript(CID, HASH, commitment);
      expect((await registry.getManuscript(CID, researcher.address))[1]).to.equal(commitment);
    });

    it("a thief who copies the author's transaction cannot open the commitment", async function () {
      const { registry, researcher, stranger, commitment } = await deploy();
      await registry.connect(stranger).submitManuscript(CID, HASH, commitment);   // copied, mined earlier
      await registry.connect(researcher).submitManuscript(CID, HASH, commitment);

      // even knowing the PDF and the secret, the formula gives a different value for the thief's wallet
      const [, thiefStored] = await registry.getManuscript(CID, stranger.address);
      expect(commit(stranger.address, SECRET, PDF)).to.not.equal(thiefStored);
      const [, authorStored] = await registry.getManuscript(CID, researcher.address);
      expect(commit(researcher.address, SECRET, PDF)).to.equal(authorStored);
    });
  });

  describe("verifyManuscript", function () {
    it("is true only for the recorded hash of that owner", async function () {
      const { registry, researcher, stranger, commitment } = await deploy();
      await registry.connect(researcher).submitManuscript(CID, HASH, commitment);
      expect(await registry.verifyManuscript(CID, researcher.address, HASH)).to.equal(true);
      expect(await registry.verifyManuscript(CID, researcher.address, TAMPERED_HASH)).to.equal(false);
      expect(await registry.verifyManuscript(CID, stranger.address, HASH)).to.equal(false);
    });

    it("is false for an unknown CID", async function () {
      const { registry, researcher } = await deploy();
      expect(await registry.verifyManuscript(CID, researcher.address, HASH)).to.equal(false);
    });
  });

  describe("assignReviewer", function () {
    it("lets the admin assign a reviewer and emits an event", async function () {
      const { registry, researcher, reviewer, commitment } = await deploy();
      await registry.connect(researcher).submitManuscript(CID, HASH, commitment);
      await expect(registry.assignReviewer(CID, researcher.address, reviewer.address))
        .to.emit(registry, "ReviewerAssigned")
        .withArgs(researcher.address, reviewer.address, CID);
      expect(await registry.isReviewerAssigned(CID, researcher.address, reviewer.address)).to.equal(true);
    });

    it("applies only to that owner's record", async function () {
      const { registry, researcher, reviewer, stranger, commitment } = await deploy();
      await registry.connect(researcher).submitManuscript(CID, HASH, commitment);
      await registry.assignReviewer(CID, researcher.address, reviewer.address);
      expect(await registry.isReviewerAssigned(CID, stranger.address, reviewer.address)).to.equal(false);
    });

    it("rejects anyone who is not the admin", async function () {
      const { registry, researcher, reviewer, stranger, commitment } = await deploy();
      await registry.connect(researcher).submitManuscript(CID, HASH, commitment);
      await expect(
        registry.connect(stranger).assignReviewer(CID, researcher.address, reviewer.address),
      ).to.be.revertedWithCustomError(registry, "NotAdmin");
    });

    it("rejects a manuscript that was never submitted", async function () {
      const { registry, researcher, reviewer } = await deploy();
      await expect(
        registry.assignReviewer(CID, researcher.address, reviewer.address),
      ).to.be.revertedWithCustomError(registry, "NotFound");
    });
  });
});
