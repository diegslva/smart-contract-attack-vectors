# Cross-Chain Bridge Attacks

Cross-chain bridges are smart contract systems that facilitate the transfer of assets and messages between different blockchains. They represent some of the highest-value targets in DeFi, as they often hold massive reserves of locked assets. Bridge attacks exploit weaknesses in message verification, validator sets, deposit/withdrawal logic, or the fundamental trust assumptions of bridging mechanisms.

Common attack surfaces include:
- **Fake deposit proofs**: submitting fabricated or replayed messages that the destination chain accepts as valid.
- **Validator/multisig compromise**: gaining control over enough signers in the bridge's validator set.
- **Signature verification flaws**: bugs in how the bridge verifies cross-chain message authenticity.
- **Replay attacks across chains**: reusing a valid message from one chain on another.
- **Uninitialized or upgradeable proxy exploits**: exploiting the bridge's proxy contracts.

## Example

### Vulnerable Bridge: Insufficient Message Verification

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice A simplified bridge contract vulnerable to fake deposit proofs.
/// The flaw: it trusts a single validator signature without proper
/// multi-sig threshold or message uniqueness checks.
contract VulnerableBridge {
    address public validator;
    mapping(address => uint256) public deposits;

    // No tracking of processed messages -- replay is possible

    constructor(address _validator) {
        validator = _validator;
    }

    /// @notice Users deposit tokens on the source chain
    function deposit() external payable {
        deposits[msg.sender] += msg.value;
        emit Deposit(msg.sender, msg.value, block.chainid);
    }

    /// @notice Users claim tokens on the destination chain with a validator signature.
    /// VULNERABLE: No nonce/replay protection, single validator, no chain ID check.
    function claim(
        address recipient,
        uint256 amount,
        bytes memory signature
    ) external {
        bytes32 message = keccak256(abi.encodePacked(recipient, amount));
        address signer = recoverSigner(message, signature);
        require(signer == validator, "Invalid signature");

        // No check if this message was already processed!
        // No chain ID included in the signed message!

        (bool sent, ) = recipient.call{value: amount}("");
        require(sent, "Transfer failed");
    }

    function recoverSigner(bytes32 message, bytes memory sig)
        internal pure returns (address)
    {
        bytes32 ethSignedHash = keccak256(
            abi.encodePacked("\x19Ethereum Signed Message:\n32", message)
        );
        (bytes32 r, bytes32 s, uint8 v) = splitSignature(sig);
        return ecrecover(ethSignedHash, v, r, s);
    }

    function splitSignature(bytes memory sig)
        internal pure returns (bytes32 r, bytes32 s, uint8 v)
    {
        require(sig.length == 65, "Invalid signature length");
        assembly {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
            v := byte(0, mload(add(sig, 96)))
        }
    }

    event Deposit(address indexed sender, uint256 amount, uint256 chainId);
}
```

**Attack vectors in the above code:**
1. **Replay attack**: The same signature can be used multiple times since processed claims are not tracked.
2. **Cross-chain replay**: No `chainId` in the signed message, so a valid signature from one chain works on another.
3. **Single point of failure**: Only one validator; if compromised, the entire bridge is drained.

### Secure Bridge Implementation

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice A more secure bridge with replay protection, chain IDs,
/// multi-sig validation, and nonce tracking.
contract SecureBridge {
    mapping(address => bool) public validators;
    uint256 public requiredSignatures;
    uint256 public validatorCount;

    // Track processed message hashes to prevent replay
    mapping(bytes32 => bool) public processedMessages;

    // Nonce per sender for ordering
    mapping(address => uint256) public nonces;

    constructor(address[] memory _validators, uint256 _required) {
        require(_required > 0 && _required <= _validators.length, "Invalid threshold");
        for (uint i = 0; i < _validators.length; i++) {
            validators[_validators[i]] = true;
        }
        validatorCount = _validators.length;
        requiredSignatures = _required;
    }

    function deposit() external payable {
        uint256 nonce = nonces[msg.sender]++;
        emit Deposit(msg.sender, msg.value, block.chainid, nonce);
    }

    function claim(
        address recipient,
        uint256 amount,
        uint256 sourceChainId,
        uint256 nonce,
        bytes[] memory signatures
    ) external {
        require(signatures.length >= requiredSignatures, "Not enough signatures");

        // Include all critical fields in the message hash
        bytes32 messageHash = keccak256(abi.encodePacked(
            recipient,
            amount,
            sourceChainId,
            block.chainid,    // destination chain
            address(this),    // this bridge contract
            nonce
        ));

        // Prevent replay
        require(!processedMessages[messageHash], "Already processed");
        processedMessages[messageHash] = true;

        // Verify multi-sig (ensure unique signers)
        address lastSigner = address(0);
        for (uint i = 0; i < signatures.length; i++) {
            address signer = recoverSigner(messageHash, signatures[i]);
            require(validators[signer], "Invalid validator");
            require(signer > lastSigner, "Duplicate or unordered signer");
            lastSigner = signer;
        }

        (bool sent, ) = recipient.call{value: amount}("");
        require(sent, "Transfer failed");

        emit Claimed(recipient, amount, sourceChainId, nonce);
    }

    function recoverSigner(bytes32 message, bytes memory sig)
        internal pure returns (address)
    {
        bytes32 ethSignedHash = keccak256(
            abi.encodePacked("\x19Ethereum Signed Message:\n32", message)
        );
        (bytes32 r, bytes32 s, uint8 v) = splitSignature(sig);
        return ecrecover(ethSignedHash, v, r, s);
    }

    function splitSignature(bytes memory sig)
        internal pure returns (bytes32 r, bytes32 s, uint8 v)
    {
        require(sig.length == 65, "Invalid sig");
        assembly {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
            v := byte(0, mload(add(sig, 96)))
        }
    }

    event Deposit(address indexed sender, uint256 amount, uint256 chainId, uint256 nonce);
    event Claimed(address indexed recipient, uint256 amount, uint256 sourceChainId, uint256 nonce);
}
```

## Preventative Techniques

1. **Replay protection**: Track processed message hashes and include nonces.
2. **Chain ID binding**: Always include source and destination chain IDs and the contract address in signed messages.
3. **Multi-signature / threshold validation**: Require M-of-N validators, not a single signer.
4. **Time delays and rate limiting**: Add withdrawal delays and per-block/per-day limits to cap maximum damage.
5. **Monitoring and circuit breakers**: Implement off-chain monitoring with automatic pause functionality when anomalous volumes are detected.
6. **Immutable or governance-timelocked upgrades**: If the bridge uses proxies, protect upgrade functions with timelocks and multi-sigs.

## Real-World Incidents

- **Ronin Bridge (March 2022)**: $625M stolen. Attackers compromised 5 of 9 validator keys (including 4 controlled by a single entity, Sky Mavis).
- **Wormhole (February 2022)**: $320M stolen. A bug in signature verification allowed the attacker to spoof guardian signatures and mint wrapped ETH on Solana without a real deposit.
- **Nomad Bridge (August 2022)**: $190M stolen. A routine upgrade initialized a trusted root as `0x00`, allowing anyone to prove arbitrary messages as valid.
- **Poly Network (August 2021)**: $611M stolen (later returned). The attacker exploited a cross-chain message that called a privileged function to change the keeper (validator) set.
- **Multichain/Fantom (July 2023)**: ~$125M drained, likely due to compromised private keys controlling the bridge's MPC (multi-party computation) setup.

#

- [Rekt News: Ronin Bridge](https://rekt.news/ronin-rekt/)
- [Rekt News: Wormhole](https://rekt.news/wormhole-rekt/)
- [Rekt News: Nomad Bridge](https://rekt.news/nomad-rekt/)
- [Chainalysis: Cross-Chain Bridge Hacks](https://blog.chainalysis.com/reports/cross-chain-bridge-hacks-2022/)
