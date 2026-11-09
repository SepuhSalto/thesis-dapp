// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title ManuscriptRegistry
/// @notice Digital notary for Proof of Priority. Stores only the IPFS CID,
///         the SHA-256 hash of the encrypted package, and the timestamp.
contract ManuscriptRegistry {
    struct ManuscriptRecord {
        address owner;      // wallet of the uploader
        bytes32 docHash;    // SHA-256 of the whole JSON package
        uint256 timestamp;  // block timestamp at submission
    }

    address public immutable admin; // Attribute Authority

    mapping(string => ManuscriptRecord) private records;
    mapping(string => mapping(address => bool)) private assigned;

    event ManuscriptSubmitted(string cid, address indexed owner, bytes32 docHash, uint256 timestamp);
    event ReviewerAssigned(string cid, address indexed reviewer);

    error NotAdmin();
    error EmptyCid();
    error AlreadySubmitted();
    error NotFound();

    constructor() {
        admin = msg.sender;
    }

    modifier onlyAdmin() {
        if (msg.sender != admin) revert NotAdmin();
        _;
    }

    /// @notice Record a manuscript's CID and hash. A CID can be recorded only once.
    function submitManuscript(string calldata cid, bytes32 docHash) external {
        if (bytes(cid).length == 0) revert EmptyCid();
        if (records[cid].timestamp != 0) revert AlreadySubmitted();

        records[cid] = ManuscriptRecord(msg.sender, docHash, block.timestamp);
        emit ManuscriptSubmitted(cid, msg.sender, docHash, block.timestamp);
    }

    /// @notice Read-only integrity check: true if the hash matches the recorded one.
    function verifyManuscript(string calldata cid, bytes32 docHash)
        external
        view
        returns (bool isValid)
    {
        ManuscriptRecord storage r = records[cid];
        return r.timestamp != 0 && r.docHash == docHash;
    }

    /// @notice Admin assigns a reviewer wallet to a manuscript.
    function assignReviewer(string calldata cid, address reviewer) external onlyAdmin {
        if (records[cid].timestamp == 0) revert NotFound();
        assigned[cid][reviewer] = true;
        emit ReviewerAssigned(cid, reviewer);
    }

    function getManuscript(string calldata cid)
        external
        view
        returns (address owner, bytes32 docHash, uint256 timestamp)
    {
        ManuscriptRecord storage r = records[cid];
        return (r.owner, r.docHash, r.timestamp);
    }

    function isReviewerAssigned(string calldata cid, address reviewer)
        external
        view
        returns (bool)
    {
        return assigned[cid][reviewer];
    }
}