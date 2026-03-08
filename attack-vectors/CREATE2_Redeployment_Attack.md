# CREATE2 Redeployment Attack

The `CREATE2` opcode deploys contracts to deterministic addresses based on the deployer's address, a salt, and the contract's creation bytecode. Unlike `CREATE`, which uses the deployer's nonce, `CREATE2` always produces the same address for the same inputs. The vulnerability arises when a contract deployed via `CREATE2` is destroyed using `selfdestruct`, and then a *different* contract is redeployed to the same address. Any contract or user that trusted the original address now interacts with potentially malicious replacement code.

**Note**: The `selfdestruct` opcode's behavior was modified by EIP-6780 (Dencun upgrade, March 2024). Post-Dencun, `selfdestruct` only sends the contract's ETH balance to the target but does **not** remove the contract's code or storage, *unless* the `selfdestruct` occurs in the same transaction as the contract's creation. This significantly limits (but does not fully eliminate) this attack vector on Ethereum mainnet. However, the attack remains fully relevant on chains that have not adopted EIP-6780 and in scenarios where `selfdestruct` and redeployment happen within the same transaction.

## Example

### Attack Mechanism (Pre-EIP-6780 or Same-Transaction Pattern)

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Factory that deploys contracts via CREATE2.
/// The vulnerability: if a deployed contract self-destructs, the factory can
/// redeploy DIFFERENT bytecode to the same address (by using a metamorphic
/// pattern where the creation code loads runtime code from storage/external source).
contract MetamorphicFactory {
    address public owner;

    // Stores the "implementation" bytecode that the metamorphic deployer will use
    bytes public implementation;

    constructor() {
        owner = msg.sender;
    }

    function setImplementation(bytes memory _impl) external {
        require(msg.sender == owner, "Not owner");
        implementation = _impl;
    }

    /// @notice Deploys a metamorphic contract. The creation bytecode is always the same
    /// (it just copies the runtime code from this factory), so the CREATE2 address
    /// is always deterministic for a given salt. But the RUNTIME code changes
    /// depending on what `implementation` is set to at deploy time.
    function deploy(bytes32 salt) external returns (address) {
        require(msg.sender == owner, "Not owner");

        // Metamorphic init code: loads runtime bytecode from the factory
        // This init code is always the same, so CREATE2 address is deterministic
        bytes memory initCode = abi.encodePacked(
            // CODECOPY the implementation from the factory into memory and RETURN it
            hex"73",                          // PUSH20
            address(this),                    // factory address
            hex"3318585733ff6000353d5260203df3" // load implementation and return
        );

        address deployed;
        assembly {
            deployed := create2(0, add(initCode, 0x20), mload(initCode), salt)
        }
        require(deployed != address(0), "Deploy failed");
        return deployed;
    }

    function getAddress(bytes32 salt) external view returns (address) {
        bytes memory initCode = abi.encodePacked(
            hex"73",
            address(this),
            hex"3318585733ff6000353d5260203df3"
        );
        bytes32 hash = keccak256(abi.encodePacked(
            bytes1(0xff),
            address(this),
            salt,
            keccak256(initCode)
        ));
        return address(uint160(uint256(hash)));
    }
}

/// @notice Phase 1: Deploy a benign contract that can self-destruct
contract BenignContract {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function doSomethingHarmless() external pure returns (string memory) {
        return "I am safe!";
    }

    function destroy() external {
        require(msg.sender == owner, "Not owner");
        selfdestruct(payable(owner));
    }
}

/// @notice Phase 2: After destruction, deploy a malicious contract to the SAME address
contract MaliciousContract {
    // This contract has completely different logic but lives at the same address

    function doSomethingHarmless() external pure returns (string memory) {
        // Same function signature, completely different behavior
        return "I stole your funds!";
    }

    function drain(address token) external {
        // Steal any tokens that were approved to the original address
        // Since this contract is at the same address, it inherits all approvals
        IERC20(token).transfer(msg.sender, IERC20(token).balanceOf(address(this)));
    }
}

interface IERC20 {
    function transfer(address, uint256) external returns (bool);
    function balanceOf(address) external view returns (uint256);
}
```

### Attack Walkthrough

```solidity
/// The attack proceeds as follows:
///
/// 1. Attacker deploys MetamorphicFactory
/// 2. Attacker sets implementation = BenignContract bytecode
/// 3. Attacker calls deploy(salt) -> BenignContract at address X
/// 4. Address X is audited, deemed safe, and granted token approvals by users/protocols
/// 5. Attacker calls BenignContract.destroy() -> address X is now empty
/// 6. Attacker sets implementation = MaliciousContract bytecode
/// 7. Attacker calls deploy(salt) -> MaliciousContract at SAME address X
/// 8. MaliciousContract.drain() steals all tokens approved to address X
```

### Vulnerable: Protocol That Trusts a CREATE2 Address Permanently

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice A vault that whitelists a contract address for withdrawals.
/// VULNERABLE: It assumes the code at the whitelisted address is immutable.
contract VulnerableVault {
    mapping(address => bool) public whitelistedStrategies;
    IERC20 public token;

    function whitelistStrategy(address strategy) external {
        // After auditing the code at `strategy`, the admin whitelists it
        // But if the strategy was deployed via CREATE2 + metamorphic pattern,
        // the code can change!
        whitelistedStrategies[strategy] = true;
    }

    function executeStrategy(address strategy, bytes calldata data) external {
        require(whitelistedStrategies[strategy], "Not whitelisted");
        // Trusts that the code at `strategy` is what was originally audited
        (bool success, ) = strategy.call(data);
        require(success, "Strategy failed");
    }
}
```

### Secure: Verify Code Hash at Runtime

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice A vault that verifies the actual code at the whitelisted address
/// has not changed before executing.
contract SecureVault {
    struct WhitelistedStrategy {
        bool active;
        bytes32 codeHash; // the expected code hash at whitelisting time
    }

    mapping(address => WhitelistedStrategy) public strategies;
    IERC20 public token;

    function whitelistStrategy(address strategy) external {
        bytes32 codeHash;
        assembly {
            codeHash := extcodehash(strategy)
        }
        require(codeHash != 0, "No code at address");

        strategies[strategy] = WhitelistedStrategy({
            active: true,
            codeHash: codeHash
        });
    }

    function executeStrategy(address strategy, bytes calldata data) external {
        WhitelistedStrategy storage s = strategies[strategy];
        require(s.active, "Not whitelisted");

        // Verify the code has NOT changed since whitelisting
        bytes32 currentCodeHash;
        assembly {
            currentCodeHash := extcodehash(strategy)
        }
        require(currentCodeHash == s.codeHash, "Code changed!");

        (bool success, ) = strategy.call(data);
        require(success, "Strategy failed");
    }
}

/// @notice Additional check: verify the address has code and was not destroyed
contract SafeInteraction {
    function isContract(address addr) internal view returns (bool) {
        uint256 size;
        assembly {
            size := extcodesize(addr)
        }
        return size > 0;
    }

    function safeInteract(address target, bytes calldata data) external {
        require(isContract(target), "No code at address");
        (bool success, ) = target.call(data);
        require(success, "Failed");
    }
}
```

## Preventative Techniques

1. **Verify code hash at interaction time**: Use `EXTCODEHASH` to check that the bytecode at an address matches the expected hash before trusting it. Store the code hash at whitelisting time and verify it on every interaction.

2. **Check for `selfdestruct` in dependencies**: During audits, check whether any contract in the dependency chain can `selfdestruct`. If it can, the address should not be permanently trusted.

3. **Avoid permanent trust based on address alone**: Do not assume that the code at an address is immutable. Always consider whether the contract could have been deployed via `CREATE2` with a metamorphic pattern.

4. **Use `EXTCODESIZE` checks**: Before interacting with a whitelisted address, verify that code still exists there. A code size of 0 indicates the contract was destroyed.

5. **Favor immutable/non-destructible contracts**: When deploying contracts that others will trust, do not include `selfdestruct` in the bytecode. Post-EIP-6780, this is less critical on Ethereum mainnet, but remains important for cross-chain deployments.

6. **Monitor for destruction events**: Off-chain monitoring can detect when a trusted contract is destroyed, triggering emergency pauses.

## Real-World Incidents

- **Tornado Cash Governance Attack (May 2023)**: The attacker submitted a governance proposal containing a contract that could `selfdestruct` and be redeployed via `CREATE2`. The proposal appeared benign during the review period, but after approval and execution, the attacker self-destructed the contract and redeployed malicious code to the same address, granting themselves 1.2M TORN tokens.
- **Metamorphic contracts research (2019-2023)**: Multiple research papers and audit reports documented the metamorphic pattern as a trust assumption violation. The 0age "metamorphic" framework formalized the technique.

#

- [0age: Metamorphic Contracts](https://medium.com/@0age/the-promise-and-the-peril-of-metamorphic-contracts-9eb8b8413c5e)
- [EIP-6780: SELFDESTRUCT Only in Same Transaction](https://eips.ethereum.org/EIPS/eip-6780)
- [Tornado Cash Governance Attack](https://news.bitcoin.com/tornado-cash-governance-attack/)
- [a]16z: CREATE2 Security Considerations](https://a16zcrypto.com/)
