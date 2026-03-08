# Storage Collision in Diamond Pattern (EIP-2535)

The Diamond Pattern (EIP-2535) enables a single proxy contract (the "diamond") to delegate calls to multiple implementation contracts ("facets"). Each facet provides a set of functions, and the diamond routes calls to the appropriate facet based on the function selector. Because all facets share the diamond's storage space via `delegatecall`, storage collisions between facets are a critical vulnerability. If two facets inadvertently use the same storage slot for different variables, they will overwrite each other's data, leading to corruption, privilege escalation, or fund loss.

Unlike simpler proxy patterns (where there is one implementation contract), the diamond pattern multiplies the collision surface because many independent facets -- potentially written by different developers -- all share the same storage layout.

## Example

### Vulnerable: Facets With Colliding Storage

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Facet A: manages user balances
/// Uses default storage layout starting at slot 0
contract VulnerableFacetA {
    // Slot 0: admin address
    address public admin;
    // Slot 1: totalDeposits
    uint256 public totalDeposits;
    // Slot 2: mapping base for balances
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
        totalDeposits += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "Insufficient");
        balances[msg.sender] -= amount;
        totalDeposits -= amount;
        (bool sent, ) = msg.sender.call{value: amount}("");
        require(sent, "Failed");
    }
}

/// @notice Facet B: manages governance
/// VULNERABLE: Also uses default storage layout starting at slot 0,
/// COLLIDING with Facet A's storage!
contract VulnerableFacetB {
    // Slot 0: owner -- COLLIDES with Facet A's admin!
    address public owner;
    // Slot 1: proposalCount -- COLLIDES with Facet A's totalDeposits!
    uint256 public proposalCount;
    // Slot 2: mapping base for votes -- COLLIDES with Facet A's balances!
    mapping(uint256 => uint256) public votes;

    function setOwner(address newOwner) external {
        require(msg.sender == owner, "Not owner");
        // This writes to slot 0 -- overwrites Facet A's admin!
        owner = newOwner;
    }

    function createProposal() external {
        // This increments slot 1 -- corrupts Facet A's totalDeposits!
        proposalCount++;
    }
}
```

When the diamond delegates calls to these facets:
1. `FacetB.createProposal()` increments `proposalCount` at slot 1, which is the same slot as `FacetA.totalDeposits`. This corrupts the deposit accounting.
2. `FacetB.setOwner()` writes to slot 0, overwriting `FacetA.admin`.
3. The `votes` mapping and `balances` mapping share the same base slot, potentially causing unpredictable data corruption.

### Secure: Diamond Storage Pattern (AppStorage or Namespaced Storage)

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Diamond Storage pattern: each facet uses a unique, deterministic
/// storage slot derived from a namespace string. This guarantees no collisions
/// between facets.

/// Facet A's storage, namespaced to a unique slot
library BalanceStorage {
    bytes32 constant STORAGE_POSITION = keccak256("diamond.storage.balance");

    struct Layout {
        address admin;
        uint256 totalDeposits;
        mapping(address => uint256) balances;
    }

    function layout() internal pure returns (Layout storage l) {
        bytes32 position = STORAGE_POSITION;
        assembly {
            l.slot := position
        }
    }
}

/// Facet B's storage, namespaced to a DIFFERENT unique slot
library GovernanceStorage {
    bytes32 constant STORAGE_POSITION = keccak256("diamond.storage.governance");

    struct Layout {
        address owner;
        uint256 proposalCount;
        mapping(uint256 => uint256) votes;
    }

    function layout() internal pure returns (Layout storage l) {
        bytes32 position = STORAGE_POSITION;
        assembly {
            l.slot := position
        }
    }
}

/// @notice Secure Facet A using namespaced storage
contract SecureFacetA {
    function deposit() external payable {
        BalanceStorage.Layout storage s = BalanceStorage.layout();
        s.balances[msg.sender] += msg.value;
        s.totalDeposits += msg.value;
    }

    function withdraw(uint256 amount) external {
        BalanceStorage.Layout storage s = BalanceStorage.layout();
        require(s.balances[msg.sender] >= amount, "Insufficient");
        s.balances[msg.sender] -= amount;
        s.totalDeposits -= amount;
        (bool sent, ) = msg.sender.call{value: amount}("");
        require(sent, "Failed");
    }

    function getBalance(address user) external view returns (uint256) {
        return BalanceStorage.layout().balances[user];
    }
}

/// @notice Secure Facet B using different namespaced storage
contract SecureFacetB {
    function setOwner(address newOwner) external {
        GovernanceStorage.Layout storage s = GovernanceStorage.layout();
        require(msg.sender == s.owner, "Not owner");
        s.owner = newOwner;
    }

    function createProposal() external {
        GovernanceStorage.Layout storage s = GovernanceStorage.layout();
        s.proposalCount++;
    }

    function getOwner() external view returns (address) {
        return GovernanceStorage.layout().owner;
    }
}
```

### Alternative Secure Pattern: AppStorage (Single Shared Struct)

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice AppStorage pattern: all facets share a single well-defined struct.
/// This is simpler but requires coordination -- all facets must agree on the struct layout.
/// New fields must ONLY be appended to the end (never inserted or reordered).

struct AppStorage {
    // Balance facet fields
    address admin;
    uint256 totalDeposits;
    mapping(address => uint256) balances;

    // Governance facet fields (appended after balance fields)
    address governanceOwner;
    uint256 proposalCount;
    mapping(uint256 => uint256) votes;

    // New fields MUST go here at the end
}

/// @notice Facet using AppStorage -- storage is explicit and shared
contract AppStorageFacetA {
    AppStorage internal s;

    function deposit() external payable {
        s.balances[msg.sender] += msg.value;
        s.totalDeposits += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(s.balances[msg.sender] >= amount, "Insufficient");
        s.balances[msg.sender] -= amount;
        s.totalDeposits -= amount;
        (bool sent, ) = msg.sender.call{value: amount}("");
        require(sent, "Failed");
    }
}

contract AppStorageFacetB {
    AppStorage internal s;

    function setOwner(address newOwner) external {
        require(msg.sender == s.governanceOwner, "Not owner");
        s.governanceOwner = newOwner;
    }

    function createProposal() external {
        s.proposalCount++;
    }
}
```

### Vulnerable: Facet Upgrade With Storage Layout Change

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice DANGEROUS: Upgrading a facet and changing the storage layout.
/// Even with namespaced storage, changing the struct layout between versions
/// corrupts existing data.

library TokenStorageV1 {
    bytes32 constant POSITION = keccak256("diamond.storage.token.v1");

    struct Layout {
        string name;       // slot N
        string symbol;     // slot N+1
        uint8 decimals;    // slot N+2
        uint256 totalSupply; // slot N+3
        mapping(address => uint256) balanceOf;
    }

    function layout() internal pure returns (Layout storage l) {
        bytes32 pos = POSITION;
        assembly { l.slot := pos }
    }
}

/// @notice WRONG: Inserting a field in the middle shifts all subsequent slots
library TokenStorageV2Bad {
    bytes32 constant POSITION = keccak256("diamond.storage.token.v1"); // Same slot!

    struct Layout {
        string name;
        string symbol;
        bool paused;        // NEW FIELD INSERTED -- shifts decimals and everything after!
        uint8 decimals;     // Was at slot N+2, now at N+3 -- COLLISION with totalSupply!
        uint256 totalSupply;
        mapping(address => uint256) balanceOf;
    }

    function layout() internal pure returns (Layout storage l) {
        bytes32 pos = POSITION;
        assembly { l.slot := pos }
    }
}

/// @notice CORRECT: Only append new fields at the end
library TokenStorageV2Good {
    bytes32 constant POSITION = keccak256("diamond.storage.token.v1");

    struct Layout {
        string name;
        string symbol;
        uint8 decimals;
        uint256 totalSupply;
        mapping(address => uint256) balanceOf;
        // V2 additions -- appended at the end, no shift
        bool paused;
        address pauseAuthority;
    }

    function layout() internal pure returns (Layout storage l) {
        bytes32 pos = POSITION;
        assembly { l.slot := pos }
    }
}
```

## Preventative Techniques

1. **Use Diamond Storage (namespaced storage)**: Each facet should store its state in a struct located at a unique storage slot derived from `keccak256("unique.namespace.string")`. This guarantees facets cannot collide.

2. **AppStorage with strict append-only rules**: If using a shared AppStorage struct, enforce that new fields are only ever appended at the end. Never insert, reorder, or remove fields.

3. **Storage layout testing**: Write tests that verify storage slot assignments have not changed between upgrades. Tools like `hardhat-storage-layout` or `foundry`'s storage inspection can automate this.

4. **Facet isolation**: Minimize shared state between facets. If two facets need to communicate, use explicit getter functions rather than sharing storage directly.

5. **Code review and tooling**: Use static analysis tools that detect storage collisions. The `diamond-1-hardhat` reference implementation includes storage collision tests.

6. **Storage gap pattern for upgradeability**: If using AppStorage, include a `uint256[50] __gap` at the end of structs to reserve space for future fields without shifting layouts.

## Real-World Context

- **EIP-2535 Diamond Standard**: Proposed by Nick Mudge, the diamond pattern is used by protocols like Aavegotchi, BarnBridge, and others. Storage management is consistently cited as the primary risk area in diamond audits.
- **Aavegotchi**: Uses the diamond pattern extensively. Their audit reports highlight storage layout verification as a critical audit item.
- **Multiple audit findings (2022-2024)**: Trail of Bits, OpenZeppelin, and Consensys Diligence have all flagged storage collision risks in diamond pattern implementations during client audits.

#

- [EIP-2535: Diamonds, Multi-Facet Proxy](https://eips.ethereum.org/EIPS/eip-2535)
- [Nick Mudge: Diamond Storage](https://dev.to/mudgen/how-diamond-storage-works-90e)
- [Diamond Reference Implementation](https://github.com/mudgen/diamond-1-hardhat)
- [AppStorage Pattern](https://dev.to/mudgen/appstorage-pattern-for-state-variables-in-solidity-3lki)
