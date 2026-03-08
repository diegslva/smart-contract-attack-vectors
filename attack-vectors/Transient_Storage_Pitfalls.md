# Transient Storage Pitfalls (EIP-1153)

EIP-1153, activated in Ethereum's Dencun upgrade (March 2024), introduced transient storage via the `TSTORE` and `TLOAD` opcodes. Transient storage behaves like regular storage within a transaction but is automatically cleared at the end of each transaction. It is significantly cheaper than persistent storage (similar gas cost to warm storage access) and is designed for use cases like reentrancy locks, single-transaction approvals, and intra-transaction communication.

However, transient storage introduces new vulnerability classes and subtle pitfalls:

- **Cross-call persistence within a transaction**: Transient storage persists across all internal and external calls within a transaction. This means values set in one call frame are visible to subsequent calls, which can create unexpected state leakage.
- **`delegatecall` context**: Transient storage in `delegatecall` operates on the calling contract's transient storage space, just like regular storage. This can cause collisions in proxy patterns.
- **No automatic reset between calls**: Unlike memory, transient storage is NOT cleared between separate calls within a transaction. It only clears at the end of the entire transaction.
- **Re-initialization assumptions**: Contracts that assume transient storage starts at zero at the beginning of a function call (as opposed to the beginning of a transaction) may be vulnerable.
- **Multicall and batch patterns**: When a contract processes multiple operations in a single transaction (e.g., via `multicall`), transient storage state from one operation leaks into subsequent operations.

## Example

### Vulnerable: Reentrancy Lock With Transient Storage Leaking in Multicall

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice A contract using transient storage for a reentrancy lock.
/// VULNERABLE when used with multicall: the lock state persists between
/// delegated calls within the same transaction.
contract VulnerableTransientLock {
    // Transient storage slot for the lock
    bytes32 constant LOCK_SLOT = keccak256("reentrancy.lock");

    modifier nonReentrant() {
        assembly {
            if tload(LOCK_SLOT) { revert(0, 0) }
            tstore(LOCK_SLOT, 1)
        }
        _;
        assembly {
            tstore(LOCK_SLOT, 0)
        }
    }

    mapping(address => uint256) public balances;

    function deposit() external payable nonReentrant {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external nonReentrant {
        require(balances[msg.sender] >= amount, "Insufficient");
        balances[msg.sender] -= amount;
        (bool sent, ) = msg.sender.call{value: amount}("");
        require(sent, "Failed");
    }

    /// @notice Multicall pattern: executes multiple calls in sequence.
    /// PROBLEM: If any call sets the reentrancy lock and then clears it,
    /// BUT a revert in a subcall causes the clear to not execute,
    /// subsequent calls in the batch will see the lock as set.
    function multicall(bytes[] calldata calls) external {
        for (uint256 i = 0; i < calls.length; i++) {
            (bool success, ) = address(this).delegatecall(calls[i]);
            require(success, "Multicall: call failed");
        }
    }
}
```

### Vulnerable: Transient Storage Callback Manipulation

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice A swap contract that uses transient storage for single-transaction
/// flash accounting. VULNERABLE: an attacker can manipulate the transient
/// state between calls within the same transaction.
contract VulnerableFlashAccounting {
    // Track net token flows in transient storage for flash operations
    bytes32 constant CREDIT_SLOT = keccak256("flash.credit");

    /// @notice Set a credit in transient storage (e.g., for flash loans)
    function setCredit(uint256 amount) internal {
        assembly {
            tstore(CREDIT_SLOT, amount)
        }
    }

    function getCredit() public view returns (uint256 credit) {
        assembly {
            credit := tload(CREDIT_SLOT)
        }
    }

    /// @notice Flash loan that expects repayment within the same transaction.
    /// Sets credit in transient storage, sends tokens, then verifies repayment.
    function flashLoan(uint256 amount) external {
        setCredit(amount);

        // External call to borrower -- they should repay
        (bool success, ) = msg.sender.call(
            abi.encodeWithSignature("onFlashLoan(uint256)", amount)
        );
        require(success, "Callback failed");

        // Check that credit was cleared (meaning repayment was made)
        require(getCredit() == 0, "Not repaid");
    }

    /// @notice Called by borrower to repay the flash loan
    function repay(uint256 amount) external {
        uint256 credit = getCredit();
        require(amount >= credit, "Insufficient repayment");
        setCredit(0);
        // transfer tokens from msg.sender to this contract...
    }
}

/// @notice Attack: In a previous call within the same transaction,
/// the attacker can pre-set the transient credit to 0, then take the flash
/// loan without actually repaying.
contract TransientStorageAttacker {
    VulnerableFlashAccounting public target;

    function attack() external {
        // Step 1: In a separate call frame (or via multicall on target),
        // manipulate the transient storage
        // If the attacker can call repay() or any function that sets credit to 0
        // BEFORE the flash loan, the post-loan check passes without repayment.

        // This is conceptual -- the exact exploit depends on available entry points
        target.flashLoan(1000 ether);
    }

    function onFlashLoan(uint256) external {
        // Don't repay -- if transient storage was pre-manipulated, this works
    }
}
```

### Vulnerable: Proxy + Transient Storage Collision

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice When using delegatecall (proxy patterns), transient storage
/// belongs to the PROXY contract, not the implementation.
/// Two different implementations using the same transient slot will collide.

contract ImplementationA {
    bytes32 constant T_SLOT = keccak256("implA.temp");

    function setTemp(uint256 val) external {
        assembly { tstore(T_SLOT, val) }
    }

    function getTemp() external view returns (uint256 val) {
        assembly { val := tload(T_SLOT) }
    }
}

contract ImplementationB {
    // COLLISION: same slot string, or intentionally different but author
    // didn't realize another impl uses the same slot
    bytes32 constant T_SLOT = keccak256("implA.temp"); // oops, copy-paste error!

    function process() external {
        uint256 val;
        assembly { val := tload(T_SLOT) }
        // val might contain data from ImplementationA's setTemp()
        // if both were called in the same transaction via the same proxy
    }
}
```

### Secure: Proper Transient Storage Patterns

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Secure reentrancy lock with transient storage that handles
/// multicall correctly by using a counter instead of a boolean.
contract SecureTransientLock {
    bytes32 constant LOCK_SLOT = keccak256("reentrancy.lock.counter");

    modifier nonReentrant() {
        assembly {
            let lockValue := tload(LOCK_SLOT)
            if gt(lockValue, 0) { revert(0, 0) }
            tstore(LOCK_SLOT, 1)
        }
        _;
        assembly {
            tstore(LOCK_SLOT, 0)
        }
    }

    mapping(address => uint256) public balances;

    function deposit() external payable nonReentrant {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external nonReentrant {
        require(balances[msg.sender] >= amount, "Insufficient");
        balances[msg.sender] -= amount;
        (bool sent, ) = msg.sender.call{value: amount}("");
        require(sent, "Failed");
    }

    /// @notice Safe multicall: does NOT use delegatecall, so each call
    /// has its own reentrancy context at the function level.
    /// Alternatively, the lock is explicitly managed around the batch.
    function multicall(bytes[] calldata calls) external {
        for (uint256 i = 0; i < calls.length; i++) {
            (bool success, ) = address(this).call(calls[i]);
            require(success, "Multicall: call failed");
        }
    }
}

/// @notice Secure flash accounting with transaction-unique nonce
/// to prevent transient state manipulation.
contract SecureFlashAccounting {
    bytes32 constant CREDIT_SLOT = keccak256("flash.credit");
    bytes32 constant NONCE_SLOT = keccak256("flash.nonce");

    function _getCreditSlot(uint256 nonce) internal pure returns (bytes32) {
        return keccak256(abi.encode(CREDIT_SLOT, nonce));
    }

    function flashLoan(uint256 amount) external {
        // Use a unique nonce for each flash loan to prevent manipulation
        uint256 nonce;
        assembly { nonce := tload(NONCE_SLOT) }
        assembly { tstore(NONCE_SLOT, add(nonce, 1)) }

        bytes32 slot = _getCreditSlot(nonce);
        assembly { tstore(slot, amount) }

        (bool success, ) = msg.sender.call(
            abi.encodeWithSignature("onFlashLoan(uint256,uint256)", amount, nonce)
        );
        require(success, "Callback failed");

        uint256 remaining;
        assembly { remaining := tload(slot) }
        require(remaining == 0, "Not repaid");
    }

    function repay(uint256 amount, uint256 nonce) external {
        bytes32 slot = _getCreditSlot(nonce);
        uint256 credit;
        assembly { credit := tload(slot) }
        require(amount >= credit, "Insufficient");
        assembly { tstore(slot, 0) }
        // transfer tokens...
    }
}
```

## Preventative Techniques

1. **Do not assume transient storage is zero at function entry**: Transient storage persists across all calls within a transaction. Another function or contract may have set a value earlier in the same transaction.

2. **Use unique slot identifiers**: Always derive transient storage slots from unique, namespaced keys. Never use raw slot numbers (0, 1, 2...). Include contract-specific and purpose-specific identifiers in the hash.

3. **Be careful with multicall + transient storage**: When using `delegatecall`-based multicall patterns, transient storage from one call in the batch is visible to subsequent calls. Design your transient storage usage to be safe in batch contexts.

4. **Avoid transient storage for authorization across call frames**: Do not use transient storage to pass authorization flags between different external calls, as any contract called within the same transaction can potentially read or manipulate those values.

5. **Prefer ephemeral patterns**: Use transient storage for truly temporary data that is written and read within the same call frame (e.g., reentrancy locks), not for cross-call communication where message passing or return values are safer.

6. **Test with multi-call scenarios**: Always test contracts that use transient storage in scenarios where multiple operations occur within a single transaction (multicall, batch, composability with other protocols).

7. **Watch for delegatecall context**: In proxy patterns, transient storage belongs to the proxy, not the implementation. Ensure different implementations using the same proxy do not collide on transient storage slots.

## Real-World Context

- **EIP-1153 was activated in March 2024** as part of the Dencun upgrade. It is now live on Ethereum mainnet.
- **Uniswap V4** is a major early adopter of transient storage, using it for flash accounting in its singleton pool design. The `TSTORE`/`TLOAD` opcodes enable efficient lock and credit tracking without persistent storage costs.
- **OpenZeppelin** released `ReentrancyGuardTransient` in Contracts v5.1, providing a gas-efficient reentrancy guard using transient storage.
- **Multiple audit reports in 2024-2025** have identified transient storage misuse, particularly in multicall patterns and cross-protocol composability scenarios.

#

- [EIP-1153: Transient Storage Opcodes](https://eips.ethereum.org/EIPS/eip-1153)
- [Ethereum Foundation: Dencun Upgrade](https://blog.ethereum.org/2024/02/27/dencun-mainnet-announcement)
- [OpenZeppelin: ReentrancyGuardTransient](https://docs.openzeppelin.com/contracts/5.x/)
- [Uniswap V4 Architecture](https://blog.uniswap.org/uniswap-v4)
- [Paradigm: Transient Storage](https://www.paradigm.xyz/)
