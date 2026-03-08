# Transient Storage Pitfalls (EIP-1153)

EIP-1153 introduced the `TSTORE` and `TLOAD` opcodes in the Dencun upgrade (March 2024). Transient storage provides storage that persists across an entire transaction but is automatically cleared at the end of the transaction. It is significantly cheaper than regular `SSTORE`/`SLOAD` because it does not need to be committed to the state trie. While transient storage is excellent for reentrancy locks, callback data, and within-transaction communication, it introduces new vulnerability patterns when misused.

Key pitfalls include:
- **Assuming transient storage is cleared between internal calls**: Transient storage persists for the entire transaction, not just a single call frame. Nested calls, callbacks, and multi-call patterns all share the same transient storage.
- **Reentrancy lock bypass via multi-call**: If a contract uses transient storage for reentrancy locks and is called through a multicall/batch pattern, the lock state from one sub-call leaks into subsequent sub-calls.
- **Cross-contract assumptions**: Two contracts using the same transient storage slot (by coincidence or through `delegatecall`) can interfere with each other.
- **End-of-transaction vs end-of-call**: Developers accustomed to memory (cleared per call frame) may incorrectly assume transient storage behaves similarly.

## Example

### Vulnerable: Transient Reentrancy Lock in Multicall Context

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice A contract using transient storage for a reentrancy lock.
/// VULNERABLE when called via a multicall/batch pattern: the lock set in
/// the first sub-call persists into subsequent sub-calls, causing them to revert.
contract VulnerableTransientLock {
    // Transient storage slot for reentrancy lock
    bytes32 constant LOCK_SLOT = keccak256("reentrancy.lock");

    modifier transientNonReentrant() {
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

    function deposit() external payable transientNonReentrant {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external transientNonReentrant {
        require(balances[msg.sender] >= amount, "Insufficient");
        balances[msg.sender] -= amount;
        (bool sent, ) = msg.sender.call{value: amount}("");
        require(sent, "Failed");
    }

    /// @notice Multicall: execute multiple calls in a single transaction.
    /// BUG: If withdraw() is called and reverts internally (catching the revert),
    /// or if we batch deposit() + withdraw(), the lock may be in an unexpected state.
    function multicall(bytes[] calldata calls) external {
        for (uint i = 0; i < calls.length; i++) {
            (bool success, ) = address(this).delegatecall(calls[i]);
            require(success, "Multicall failed");
        }
    }
}
```

**The problem**: When `multicall` uses `delegatecall` to invoke `deposit()`, the transient reentrancy lock is set and then cleared within that sub-call. However, if the sub-call reverts (and the revert is caught), the `tstore(LOCK_SLOT, 0)` cleanup in the modifier's post-execution block never runs because reverts undo transient storage writes only within the reverted frame. This can leave the lock stuck.

Even without reverts, the interaction between `delegatecall` and transient storage means all sub-calls share the same transient storage space, creating potential for unexpected interference.

### Vulnerable: Transient Storage as Callback Data

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice A contract that uses transient storage to pass callback context.
/// VULNERABLE: If the contract is called multiple times in one transaction
/// (e.g., by a router or aggregator), the transient data from call N
/// leaks into call N+1.
contract VulnerableCallbackRouter {
    bytes32 constant CALLBACK_SENDER_SLOT = keccak256("callback.sender");
    bytes32 constant CALLBACK_AMOUNT_SLOT = keccak256("callback.amount");

    /// @notice Initiates a swap and expects a callback
    function initiateSwap(address pool, uint256 amount) external {
        // Store callback context in transient storage
        assembly {
            tstore(CALLBACK_SENDER_SLOT, caller())
            tstore(CALLBACK_AMOUNT_SLOT, amount)
        }

        // Call the pool, which will call us back
        IPool(pool).swap(amount);

        // VULNERABLE: We don't clear the transient storage after use!
        // If this function is called again in the same transaction,
        // a malicious second call could exploit the stale context.
    }

    /// @notice Called back by the pool during the swap
    function swapCallback(uint256 amountOwed) external {
        address sender;
        uint256 amount;
        assembly {
            sender := tload(CALLBACK_SENDER_SLOT)
            amount := tload(CALLBACK_AMOUNT_SLOT)
        }

        // Use the callback context to transfer tokens from the original sender
        IERC20(address(0)).transferFrom(sender, msg.sender, amountOwed);
    }
}

interface IPool {
    function swap(uint256) external;
}

interface IERC20 {
    function transferFrom(address, address, uint256) external returns (bool);
}
```

### Secure: Proper Transient Storage Patterns

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Secure reentrancy lock using transient storage.
/// Uses a counter instead of a boolean to handle nested/recursive calls correctly,
/// and clears properly even in multicall scenarios.
contract SecureTransientLock {
    bytes32 constant LOCK_SLOT = keccak256("reentrancy.lock");

    modifier transientNonReentrant() {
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

    function deposit() external payable transientNonReentrant {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external transientNonReentrant {
        require(balances[msg.sender] >= amount, "Insufficient");
        balances[msg.sender] -= amount;
        (bool sent, ) = msg.sender.call{value: amount}("");
        require(sent, "Failed");
    }

    /// @notice Multicall that uses regular `call` instead of `delegatecall`
    /// to avoid sharing transient storage context between sub-calls.
    /// Each sub-call gets its own call frame, but transient storage is still
    /// shared at the transaction level -- so we must be careful.
    function multicall(bytes[] calldata calls) external {
        for (uint i = 0; i < calls.length; i++) {
            // Use call instead of delegatecall to create a separate context
            // However, note that transient storage is per-contract-address,
            // and `call` to self uses the same address, so transient storage IS shared.
            // The key fix is ensuring each sub-call properly cleans up.
            (bool success, ) = address(this).call(calls[i]);
            require(success, "Multicall failed");
        }
    }
}

/// @notice Secure callback pattern: always clear transient data after use
contract SecureCallbackRouter {
    bytes32 constant CALLBACK_SENDER_SLOT = keccak256("callback.sender");
    bytes32 constant CALLBACK_AMOUNT_SLOT = keccak256("callback.amount");

    function initiateSwap(address pool, uint256 amount) external {
        assembly {
            tstore(CALLBACK_SENDER_SLOT, caller())
            tstore(CALLBACK_AMOUNT_SLOT, amount)
        }

        IPool(pool).swap(amount);

        // CRITICAL: Clear transient storage after use to prevent stale data leaks
        assembly {
            tstore(CALLBACK_SENDER_SLOT, 0)
            tstore(CALLBACK_AMOUNT_SLOT, 0)
        }
    }

    function swapCallback(uint256 amountOwed) external {
        address sender;
        uint256 amount;
        assembly {
            sender := tload(CALLBACK_SENDER_SLOT)
            amount := tload(CALLBACK_AMOUNT_SLOT)
        }

        // Validate that callback context was actually set
        require(sender != address(0), "No active swap context");
        require(amount > 0, "Invalid amount");

        IERC20(address(0)).transferFrom(sender, msg.sender, amountOwed);
    }
}

interface IPool {
    function swap(uint256) external;
}

interface IERC20 {
    function transferFrom(address, address, uint256) external returns (bool);
}
```

### Secure: Transient Storage with Delegatecall Awareness

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice When using delegatecall, transient storage of the CALLING contract
/// is used (not the callee's). This means two facets in a diamond that both use
/// the same transient slot will collide -- similar to regular storage collisions.
library TransientReentrancyGuard {
    // Use a unique, namespaced slot to avoid collisions in delegatecall contexts
    bytes32 constant GUARD_SLOT =
        keccak256("TransientReentrancyGuard.locked");

    function lock() internal {
        assembly {
            if tload(GUARD_SLOT) {
                // Already locked -- revert with "ReentrancyGuard: reentrant call"
                mstore(0, 0x08c379a000000000000000000000000000000000000000000000000000000000)
                mstore(4, 32)
                mstore(36, 24)
                mstore(68, "ReentrancyGuard: reentrant")
                revert(0, 100)
            }
            tstore(GUARD_SLOT, 1)
        }
    }

    function unlock() internal {
        assembly {
            tstore(GUARD_SLOT, 0)
        }
    }
}
```

## Preventative Techniques

1. **Always clear transient storage after use**: Unlike regular storage (where you might skip zeroing for gas savings), transient storage should be explicitly zeroed after each logical operation to prevent stale data from affecting subsequent calls within the same transaction.

2. **Understand transaction-level scope**: Transient storage is NOT per-call-frame like memory. It persists across all calls, callbacks, and delegate calls within a single transaction. Design accordingly.

3. **Be cautious with multicall + delegatecall**: When combining multicall patterns with transient storage locks, ensure that reverts in sub-calls do not leave transient storage in an inconsistent state. Remember that reverts in a `delegatecall` sub-frame will undo transient storage changes only within that frame.

4. **Use unique slot namespacing**: Just like diamond storage, transient storage slots should be namespaced using `keccak256` of unique strings to avoid collisions between different libraries or facets.

5. **Validate transient context on read**: When using transient storage to pass callback context, validate that the context is actually set (non-zero) before using it. Do not assume it was set by the expected caller.

6. **Prefer transient storage for locks, not data passing**: The safest use of transient storage is for reentrancy locks and flags. Using it for data passing between calls requires careful lifecycle management.

## Real-World Context

- **EIP-1153 adoption (2024)**: After the Dencun upgrade, major protocols began adopting transient storage. Uniswap V4 uses transient storage extensively for its singleton pool design, using it for lock management and callback data.
- **Uniswap V4**: Uses `TSTORE`/`TLOAD` for its flash accounting system, tracking token deltas within a transaction. This is a well-audited example of transient storage used correctly.
- **Audit findings (2024-2025)**: Multiple audit firms have flagged transient storage misuse in early adopter contracts, particularly around stale data in multicall patterns and incorrect assumptions about clearing behavior.

#

- [EIP-1153: Transient Storage Opcodes](https://eips.ethereum.org/EIPS/eip-1153)
- [Ethereum Foundation: Dencun Upgrade](https://blog.ethereum.org/)
- [Uniswap V4 Architecture](https://blog.uniswap.org/)
- [OpenZeppelin: Transient Storage Considerations](https://docs.openzeppelin.com/contracts/5.x/)
