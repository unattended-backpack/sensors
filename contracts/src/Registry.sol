// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.25;

/// The on-chain enrolled-device registry.
///
/// Holds the hash-tree root over enrolled device keys and a hash of the funder
/// public-key set. The aggregation proof's `registryRoot` output is checked
/// against `root` here, anchoring "every contributing key is enrolled" to chain
/// state.
///
/// Enrollment is permissioned to the owner (in production: aid-org/funder
/// co-sign). Key rotation history, revocation (`active-until-epoch`), and a
/// richer governance model come later; this is the minimal anchor.
contract Registry {
    address public owner;
    bytes32 public root;
    bytes32 public funderSetHash;

    event OwnerTransferred(address indexed from, address indexed to);
    event RootUpdated(bytes32 indexed previous, bytes32 indexed current);
    event FunderSetUpdated(bytes32 indexed previous, bytes32 indexed current);

    error NotOwner();
    error ZeroAddress();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    constructor(bytes32 root_, bytes32 funderSetHash_) {
        owner = msg.sender;
        root = root_;
        funderSetHash = funderSetHash_;
        emit OwnerTransferred(address(0), msg.sender);
        emit RootUpdated(bytes32(0), root_);
        emit FunderSetUpdated(bytes32(0), funderSetHash_);
    }

    function setRoot(bytes32 root_) external onlyOwner {
        emit RootUpdated(root, root_);
        root = root_;
    }

    function setFunderSet(bytes32 funderSetHash_) external onlyOwner {
        emit FunderSetUpdated(funderSetHash, funderSetHash_);
        funderSetHash = funderSetHash_;
    }

    function transferOwnership(address to) external onlyOwner {
        if (to == address(0)) revert ZeroAddress();
        emit OwnerTransferred(owner, to);
        owner = to;
    }
}
