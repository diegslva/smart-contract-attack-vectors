# Storage Collision in Diamond Pattern (EIP-2535)

The Diamond pattern (EIP-2535) enables a single proxy contract to delegate calls to multiple implementation contracts (called "facets"). Each facet provides a subset of the diamond's functionality. Because all facets share the same storage space (the diamond's storage), improper storage layout management between facets can lead to storage collisions -- where two facets inadvertently read or write to the same storage slot, corrupting each other's data.

This vulnerability is more subtle than proxy storage collision (covered separately) because:
- There are *multiple* implementation contracts sharing storage, not just one.
- Adding or upgrading a single facet can break others.
- The diamond may have many facets written by different authors or teams.
- Standard Solidity storage layout tools are designed for single-contract inheritance, not multi-facet diamonds.

## Example

### Vulnerable: Two Facets With Colliding Storage

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Diamond proxy that delegates to different facets based on function selector.
contract DiamondProxy {
    // Maps function selectors to facet addresses
    mapping(bytes4 => address) public facets;

    fallback() external payable {
        address facet = facets[msg.sig];
        require(facet != address(0), "Function not found");

        assembly {
            calldatacopy(0, 0, calldatasize())
            let result := delegatecall(gas(), facet, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch result
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }
}

/// @notice Facet A -- manages user balances.
/// Uses standard Solidity storage layout starting at slot 0.
contract VulnerableFacetA {
    // Slot 0: totalUsers
    uint256 public totalUsers;
    // Slot 1: admin
    address public admin;
    // Slot 2: mapping base slot for balances
    mapping(address => uint256) public balances;

    function deposit() external payable {
        if (balances[msg.sender] == 0) totalUsers++;
        balances[msg.sender] += msg.value;
    }

    function getBalance(address user) external view returns (uint256) {
        return balances[user];
    }
}

/// @notice Facet B -- manages governance.
/// COLLISION: Also starts storage at slot 0, overlapping with FacetA!
contract VulnerableFacetB {
    // Slot 0: proposalCount -- COLLIDES with FacetA's totalUsers!
    uint256 public proposalCount;
    // Slot 1: governor -- COLLIDES with FacetA's admin!
    address public governor;
    // Slot 2: mapping base slot -- COLLIDES with FacetA's balances!
    mapping(uint256 => string) public proposals;

    function createProposal(string calldata description) external {
        // Writing to proposalCount also overwrites totalUsers in FacetA!
        proposals[proposalCount] = description;
        proposalCount++;
    }

    function setGovernor(address _governor) external {
        // Writing to governor also overwrites admin in FacetA!
        governor = _governor;
    }
}
```

**What happens:**
- When `FacetB.createProposal()` increments `proposalCount`, it also corrupts `FacetA.totalUsers` (same slot 0).
- When `FacetB.setGovernor()` writes to slot 1, it overwrites `FacetA.admin`.
- The `proposals` mapping in FacetB and `balances` mapping in FacetA share the same base slot, leading to unpredictable data corruption.

### Secure: Diamond Storage Pattern

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice The Diamond Storage pattern: each facet namespaces its storage
/// using a unique struct stored at a deterministic, non-colliding slot
/// derived from a hash. This is the standard approach recommended by EIP-2535.

/// @notice Library for FacetA's storage
library FacetAStorage {
    // Unique hash ensures this won't collide with any other facet's storage
    bytes32 constant STORAGE_POSITION = keccak256("diamond.facetA.storage");

    struct Layout {
        uint256 totalUsers;
        address admin;
        mapping(address => uint256) balances;
    }

    function layout() internal pure returns (Layout storage l) {
        bytes32 position = STORAGE_POSITION;
        assembly {
            l.slot := position
        }
    }
}

/// @notice Library for FacetB's storage
library FacetBStorage {
    // Different hash = different storage region, guaranteed no collision
    bytes32 constant STORAGE_POSITION = keccak256("diamond.facetB.storage");

    struct Layout {
        uint256 proposalCount;
        address governor;
        mapping(uint256 => string) proposals;
    }

    function layout() internal pure returns (Layout storage l) {
        bytes32 position = STORAGE_POSITION;
        assembly {
            l.slot := position
        }
    }
}

/// @notice FacetA using namespaced storage -- safe from collisions
contract SecureFacetA {
    function deposit() external payable {
        FacetAStorage.Layout storage s = FacetAStorage.layout();
        if (s.balances[msg.sender] == 0) s.totalUsers++;
        s.balances[msg.sender] += msg.value;
    }

    function getBalance(address user) external view returns (uint256) {
        return FacetAStorage.layout().balances[user];
    }

    function getTotalUsers() external view returns (uint256) {
        return FacetAStorage.layout().totalUsers;
    }
}

/// @notice FacetB using namespaced storage -- safe from collisions
contract SecureFacetB {
    function createProposal(string calldata description) external {
        FacetBStorage.Layout storage s = FacetBStorage.layout();
        s.proposals[s.proposalCount] = description;
        s.proposalCount++;
    }

    function setGovernor(address _governor) external {
        FacetBStorage.layout().governor = _governor;
    }

    function getProposalCount() external view returns (uint256) {
        return FacetBStorage.layout().proposalCount;
    }
}
```

### AppStorage Pattern (Alternative)

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice The AppStorage pattern: a single shared struct that ALL facets use.
/// This ensures a unified storage layout, but requires coordination when
/// adding new fields.
struct AppStorage {
    // FacetA fields
    uint256 totalUsers;
    address admin;
    mapping(address => uint256) balances;

    // FacetB fields
    uint256 proposalCount;
    address governor;
    mapping(uint256 => string) proposals;

    // IMPORTANT: New fields must ONLY be added at the END of this struct.
    // Never remove or reorder existing fields.
    // Never insert fields in the middle.
}

contract FacetAWithAppStorage {
    AppStorage internal s;

    function deposit() external payable {
        if (s.balances[msg.sender] == 0) s.totalUsers++;
        s.balances[msg.sender] += msg.value;
    }
}

contract FacetBWithAppStorage {
    AppStorage internal s;

    function createProposal(string calldata description) external {
        s.proposals[s.proposalCount] = description;
        s.proposalCount++;
    }
}
```

### Secure: Using Solidity 0.8.20+ Namespace Feature

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Solidity 0.8.20 introduced user-defined storage layout via
/// the `using ... for ...` pattern, and the community is exploring
/// native namespace support. The ERC-7201 standard formalizes namespaced storage.

/// @notice ERC-7201 compliant storage location calculation
/// Formula: keccak256(abi.encode(uint256(keccak256("namespace.id")) - 1)) & ~bytes32(uint256(0xff))
library ERC7201Storage {
    // ERC-7201 formula for "example.facetA"
    bytes32 constant FACET_A_SLOT =
        keccak256(abi.encode(uint256(keccak256("example.facetA")) - 1));

    struct FacetAData {
        uint256 totalUsers;
        address admin;
        mapping(address => uint256) balances;
    }

    function facetAStorage() internal pure returns (FacetAData storage data) {
        bytes32 slot = FACET_A_SLOT;
        assembly {
            data.slot := slot
        }
    }
}
```

## Preventative Techniques

1. **Diamond Storage pattern (recommended)**: Each facet stores its data in a struct located at a hash-derived storage slot (`keccak256("unique.namespace.string")`). This guarantees non-collision between facets.

2. **AppStorage pattern**: Use a single shared `AppStorage` struct that all facets reference. This requires all teams to coordinate on the struct, but eliminates the possibility of independent facets colliding. New fields must always be appended at the end.

3. **ERC-7201 namespaced storage**: The emerging ERC-7201 standard formalizes the namespaced storage approach, providing a canonical formula for computing storage locations and tooling support for collision detection.

4. **Storage layout tooling**: Use tools like `hardhat-storage-layout`, `foundry`'s storage inspector, or `slither`'s storage analysis to verify that no two facets write to overlapping storage slots.

5. **Never use default Solidity storage layout in facets**: Facets should never declare state variables directly at the contract level using standard Solidity layout (slot 0, 1, 2, ...), as every facet would start at the same slots.

6. **Append-only storage upgrades**: When upgrading facets, never remove or reorder fields in storage structs. Only append new fields at the end. Violating this principle corrupts all subsequent slots.

7. **Comprehensive testing**: Write tests that exercise multiple facets in sequence and verify that state changes in one facet do not affect another facet's data.

## Real-World Context

- **EIP-2535 Diamonds**: The Diamond standard was authored by Nick Mudge and has been adopted by several protocols. Storage collision is the most commonly cited risk in Diamond audits.
- **Multiple audit reports** from firms like Consensys Diligence, Trail of Bits, and OpenZeppelin have flagged storage collision risks in Diamond implementations.
- **ERC-7201**: Proposed in 2023 to standardize namespaced storage across all proxy patterns, not just Diamonds. Gaining adoption in OpenZeppelin Contracts v5.

#

- [EIP-2535: Diamonds, Multi-Facet Proxy](https://eips.ethereum.org/EIPS/eip-2535)
- [ERC-7201: Namespaced Storage Layout](https://eips.ethereum.org/EIPS/eip-7201)
- [Nick Mudge: Diamond Storage](https://dev.to/mudgen/how-diamond-storage-works-90e)
- [OpenZeppelin: Proxy Storage Collision](https://docs.openzeppelin.com/upgrades-plugins/1.x/proxies#storage-collisions-between-implementation-versions)
- [Louper: Diamond Inspector](https://louper.dev/)
