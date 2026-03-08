# Returnbomb Attack

The returnbomb attack exploits how Solidity handles return data from external calls. When a contract makes a low-level call (`call`, `staticcall`, `delegatecall`) to an external contract, the EVM copies the entire return data into the calling contract's memory. An attacker can craft a malicious contract that returns an extremely large byte array, causing the caller to consume massive amounts of gas for memory expansion. This can cause the calling transaction to run out of gas, effectively creating a denial-of-service condition.

The attack is particularly dangerous in contracts that:
- Forward calls to arbitrary or user-supplied addresses.
- Use `try/catch` blocks (which still copy return data).
- Act as relayers, multisigs, or meta-transaction processors.
- Use low-level calls with the assumption that failure handling is cheap.

The cost arises from the EVM's memory expansion cost model: memory is cheap for small sizes but grows quadratically. A return value of, say, 100KB can cost hundreds of thousands of gas units just for the memory copy, even if the caller never reads the data.

## Example

### Vulnerable: Relayer That Forwards Calls

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice A meta-transaction relayer that forwards calls.
/// VULNERABLE: The return data from the target is fully copied into memory,
/// allowing the target to return a massive payload and consume all forwarded gas.
contract VulnerableRelayer {
    mapping(address => uint256) public nonces;

    /// @notice Forwards a call to a target contract.
    /// The attacker deploys a malicious target that returns a huge byte array.
    /// Even though we don't use the return data, Solidity's .call() copies it all.
    function relay(
        address target,
        bytes calldata data,
        uint256 nonce
    ) external {
        require(nonce == nonces[msg.sender]++, "Invalid nonce");

        // VULNERABLE: return data is fully copied into memory
        (bool success, ) = target.call(data);

        if (!success) {
            // Even in the failure path, the return data was already copied
            revert("Call failed");
        }
    }
}

/// @notice Malicious contract that returns a huge payload
contract ReturnBomber {
    fallback() external payable {
        assembly {
            // Return 100KB of data -- costs the CALLER enormous gas for memory expansion
            return(0, 100000)
        }
    }
}
```

### Vulnerable: Multisig With Unbounded Return Data

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice A simplified multisig wallet vulnerable to returnbomb.
/// When executing approved transactions, the return data from the target
/// can force excessive memory allocation.
contract VulnerableMultisig {
    address[] public owners;
    uint256 public threshold;

    struct Transaction {
        address to;
        uint256 value;
        bytes data;
        uint256 confirmations;
        bool executed;
    }

    Transaction[] public transactions;
    mapping(uint256 => mapping(address => bool)) public confirmed;

    function executeTransaction(uint256 txId) external {
        Transaction storage txn = transactions[txId];
        require(txn.confirmations >= threshold, "Not confirmed");
        require(!txn.executed, "Already executed");

        txn.executed = true;

        // VULNERABLE: No limit on return data size
        (bool success, ) = txn.to.call{value: txn.value}(txn.data);
        require(success, "Execution failed");
    }
}
```

### Secure: Using Assembly to Limit Return Data Copy

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Secure relayer that limits how much return data is copied into memory.
contract SecureRelayer {
    mapping(address => uint256) public nonces;

    /// @notice Forwards a call but limits return data copy to prevent returnbomb.
    function relay(
        address target,
        bytes calldata data,
        uint256 nonce
    ) external returns (bool success) {
        require(nonce == nonces[msg.sender]++, "Invalid nonce");

        assembly {
            // Allocate calldata
            let cdLen := data.length
            let cdPtr := mload(0x40)
            calldatacopy(cdPtr, data.offset, cdLen)

            // Make the call but do NOT copy return data yet
            success := call(
                gas(),      // forward all gas
                target,
                0,          // no value
                cdPtr,
                cdLen,
                0,          // don't copy return data to memory
                0           // return data size = 0
            )

            // returndatasize() tells us how much data was returned,
            // but we haven't copied it. We can choose to copy only
            // what we need (or nothing at all).

            // If we need some return data, copy a bounded amount:
            // let maxReturnSize := 256
            // let copySize := returndatasize()
            // if gt(copySize, maxReturnSize) { copySize := maxReturnSize }
            // returndatacopy(cdPtr, 0, copySize)
        }
    }

    /// @notice Alternative: Use ExcessivelySafeCall library pattern
    function relayWithLimit(
        address target,
        bytes calldata data,
        uint256 maxReturnSize,
        uint256 nonce
    ) external returns (bool success, bytes memory returnData) {
        require(nonce == nonces[msg.sender]++, "Invalid nonce");

        assembly {
            let cdLen := data.length
            let cdPtr := mload(0x40)
            calldatacopy(cdPtr, data.offset, cdLen)

            success := call(gas(), target, 0, cdPtr, cdLen, 0, 0)

            // Only copy up to maxReturnSize bytes
            let toCopy := returndatasize()
            if gt(toCopy, maxReturnSize) {
                toCopy := maxReturnSize
            }

            // Allocate memory for bounded return data
            returnData := mload(0x40)
            mstore(returnData, toCopy)
            returndatacopy(add(returnData, 0x20), 0, toCopy)
            mstore(0x40, add(add(returnData, 0x20), toCopy))
        }
    }
}

/// @notice Secure multisig using bounded return data copy
contract SecureMultisig {
    uint256 public constant MAX_RETURN_SIZE = 4096; // 4KB max return data

    address[] public owners;
    uint256 public threshold;

    struct Transaction {
        address to;
        uint256 value;
        bytes data;
        uint256 confirmations;
        bool executed;
    }

    Transaction[] public transactions;
    mapping(uint256 => mapping(address => bool)) public confirmed;

    function executeTransaction(uint256 txId) external returns (bool success) {
        Transaction storage txn = transactions[txId];
        require(txn.confirmations >= threshold, "Not confirmed");
        require(!txn.executed, "Already executed");

        txn.executed = true;

        assembly {
            // Load transaction data
            let dataPtr := mload(0x40)
            let dataLen := mload(add(txn.slot, 3)) // simplified; real impl uses proper slot calc

            success := call(
                gas(),
                sload(txn.slot),    // to address
                sload(add(txn.slot, 1)), // value
                dataPtr,
                dataLen,
                0,  // don't auto-copy return data
                0   // zero return size -- prevents returnbomb
            )
        }

        require(success, "Execution failed");
    }
}
```

### Using the ExcessivelySafeCall Library

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Nomad's ExcessivelySafeCall library (simplified).
/// This is the standard solution for the returnbomb problem.
library ExcessivelySafeCall {
    function excessivelySafeCall(
        address target,
        uint256 gasAmount,
        uint256 value,
        uint16 maxReturnSize,
        bytes memory callData
    ) internal returns (bool success, bytes memory returnData) {
        assembly {
            let dataLen := mload(callData)
            let dataPtr := add(callData, 0x20)

            success := call(
                gasAmount,
                target,
                value,
                dataPtr,
                dataLen,
                0,  // don't copy return data
                0
            )

            // Copy bounded return data
            let toCopy := returndatasize()
            if gt(toCopy, maxReturnSize) {
                toCopy := maxReturnSize
            }

            returnData := mload(0x40)
            mstore(returnData, toCopy)
            returndatacopy(add(returnData, 0x20), 0, toCopy)
            mstore(0x40, add(add(returnData, 0x20), toCopy))
        }
    }
}
```

## Preventative Techniques

1. **Use `ExcessivelySafeCall`**: The Nomad team's library provides a drop-in replacement for `.call()` that limits return data copy size. This is the most battle-tested solution.

2. **Assembly-level call with zero return buffer**: When you do not need return data, use inline assembly to make the call with `returndatasize = 0`, preventing any automatic memory copy.

3. **Bound return data explicitly**: If you need return data, use assembly to check `returndatasize()` and copy only up to a maximum, discarding the rest.

4. **Gas stipend management**: When forwarding gas to untrusted contracts, consider reserving enough gas for post-call processing. Use `{gas: specificAmount}` instead of forwarding all remaining gas.

5. **Avoid try/catch for untrusted calls**: Solidity's `try/catch` still copies all return data into memory. Use low-level assembly calls instead when interacting with untrusted contracts.

## Real-World Context

- **Nomad Bridge**: The ExcessivelySafeCall library was created by the Nomad team specifically to address the returnbomb vulnerability in cross-chain messaging contracts where arbitrary external calls are made.
- **Gelato, Gnosis Safe, and other relayer/multisig systems**: Any contract that forwards calls to arbitrary addresses is potentially vulnerable. Multiple audit reports have flagged this pattern.
- **EIP-150 (63/64 gas rule)**: The returnbomb interacts with the 63/64 gas rule -- the caller retains 1/64 of gas after a call. If the return data copy exhausts the remaining gas, the transaction fails even though the sub-call succeeded.

#

- [Nomad: ExcessivelySafeCall Library](https://github.com/nomad-xyz/ExcessivelySafeCall)
- [Trail of Bits: Returnbomb Analysis](https://www.trailofbits.com/)
- [Solidity Docs: Low-Level Calls](https://docs.soliditylang.org/en/latest/units-and-global-variables.html#members-of-address-types)
- [EVM Memory Expansion Costs](https://www.evm.codes/#51)
