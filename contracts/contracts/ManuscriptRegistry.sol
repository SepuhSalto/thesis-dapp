// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title ManuscriptRegistry
/// @notice Digital notary for Proof of Priority. Stores only hashes and a timestamp, never the document.
///
/// Records are kept per (owner wallet, CID). Nobody can block an author by registering the author's CID
/// first: that only creates a separate record under the other wallet.
///
/// The commitment is SHA-256(domain || owner wallet || secret || SHA-256(PDF)), computed off-chain.
/// Because the owner's wallet is inside it, someone who copies a pending transaction gets a commitment
/// that they can never open for their own wallet.
contract ManuscriptRegistry {
    struct ManuscriptRecord {
        bytes32 docHash;     // SHA-256 of the whole encrypted JSON package (integrity)
        bytes32 commitment;  // binds the original PDF to the owner's wallet (priority)
        uint256 timestamp;   // block timestamp at submission
    }

    address public immutable admin; // Attribute Authority

    mapping(address => mapping(string => ManuscriptRecord)) private records;
    mapping(address => mapping(string => mapping(address => bool))) private assigned;

    event ManuscriptSubmitted(
        address indexed owner, string cid, bytes32 docHash, bytes32 commitment, uint256 timestamp
    );
    event ReviewerAssigned(address indexed owner, address indexed reviewer, string cid);

    error NotAdmin();
    error EmptyCid();
    error EmptyHash();
    error AlreadySubmitted();
    error NotFound();

    constructor() {
        admin = msg.sender;
    }

    modifier onlyAdmin() {
        if (msg.sender != admin) revert NotAdmin();
        _;
    }

    /// @notice Record a manuscript for the calling wallet. A wallet can record a CID only once.
    function submitManuscript(string calldata cid, bytes32 docHash, bytes32 commitment) external {
        if (bytes(cid).length == 0) revert EmptyCid();
        if (docHash == bytes32(0) || commitment == bytes32(0)) revert EmptyHash();
        if (records[msg.sender][cid].timestamp != 0) revert AlreadySubmitted();

        records[msg.sender][cid] = ManuscriptRecord(docHash, commitment, block.timestamp);
        emit ManuscriptSubmitted(msg.sender, cid, docHash, commitment, block.timestamp);
    }

    /// @notice Read-only integrity check: true if the hash matches the one this owner recorded.
    function verifyManuscript(string calldata cid, address owner, bytes32 docHash)
        external
        view
        returns (bool isValid)
    {
        ManuscriptRecord storage r = records[owner][cid];
        return r.timestamp != 0 && r.docHash == docHash;
    }

    /// @notice Admin assigns a reviewer wallet to one owner's manuscript.
    function assignReviewer(string calldata cid, address owner, address reviewer) external onlyAdmin {
        if (records[owner][cid].timestamp == 0) revert NotFound();
        assigned[owner][cid][reviewer] = true;
        emit ReviewerAssigned(owner, reviewer, cid);
    }

    /// @notice A timestamp of 0 means this owner never recorded this CID.
    function getManuscript(string calldata cid, address owner)
        external
        view
        returns (bytes32 docHash, bytes32 commitment, uint256 timestamp)
    {
        ManuscriptRecord storage r = records[owner][cid];
        return (r.docHash, r.commitment, r.timestamp);
    }

    function isReviewerAssigned(string calldata cid, address owner, address reviewer)
        external
        view
        returns (bool)
    {
        return assigned[owner][cid][reviewer];
    }
}
