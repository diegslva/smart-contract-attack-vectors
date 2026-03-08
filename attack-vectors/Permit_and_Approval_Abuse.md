# Permit and Approval Abuse (ERC-2612)

ERC-2612 introduced the `permit()` function to ERC-20 tokens, allowing users to approve token spending via off-chain signatures rather than on-chain `approve()` transactions. While this improves UX by enabling gasless approvals, it introduces a new class of attack vectors centered around signature theft, phishing, and unexpected approval interactions.

The key vulnerability areas include:
- **Signature phishing**: Tricking users into signing permit messages that grant unlimited token approvals to attacker-controlled addresses.
- **Permit front-running**: An attacker uses a stolen or leaked permit signature before the intended recipient.
- **Grief via permit on `transferFrom` flow**: An attacker front-runs a transaction that expects to call `permit` + `transferFrom` by submitting the permit separately, causing the victim's bundled transaction to revert.
- **Non-standard permit implementations**: Some tokens implement `permit` differently (e.g., DAI's non-EIP-2612 permit), leading to integration bugs.
- **Infinite approval persistence**: Signed permits with `type(uint256).max` allowance that never expire (or have very long deadlines) can be exploited long after the user forgot they signed.

## Example

### Vulnerable: Bundled Permit + Transfer Without Revert Protection

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC20/extensions/IERC20Permit.sol";
import "@openzeppelin/contracts/token/ERC20/IERC20.sol";

/// @notice A contract that bundles permit + transferFrom.
/// VULNERABLE to front-running: an attacker can extract the permit signature
/// from the mempool and call permit() directly, causing this function to revert
/// when it tries to call permit() again (since the nonce was already consumed).
contract VulnerablePermitDeposit {
    IERC20 public token;

    mapping(address => uint256) public balances;

    constructor(address _token) {
        token = IERC20(_token);
    }

    /// @notice VULNERABLE: If an attacker front-runs with the same permit params,
    /// the permit() call here will revert (nonce already used), and the entire
    /// deposit fails. The user's funds are not stolen but the operation is griefed.
    function depositWithPermit(
        uint256 amount,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        // This will revert if someone already used this permit signature
        IERC20Permit(address(token)).permit(
            msg.sender,
            address(this),
            amount,
            deadline,
            v,
            r,
            s
        );

        token.transferFrom(msg.sender, address(this), amount);
        balances[msg.sender] += amount;
    }
}
```

### Phishing Attack Pattern

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Demonstrates how a phishing contract exploits permit signatures.
/// A malicious dApp tricks users into signing a permit for a trusted-looking contract,
/// but the spender is actually the attacker's address.
contract PhishingExploit {
    address public attacker;

    constructor() {
        attacker = msg.sender;
    }

    /// @notice The phishing dApp calls this after tricking the user into signing a permit.
    /// The user thinks they are approving a legitimate contract, but the permit
    /// was crafted to approve the attacker's address as spender.
    function executePhishing(
        address token,
        address victim,
        uint256 amount,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        // Use the victim's permit signature to grant allowance to the attacker
        IERC20Permit(token).permit(victim, attacker, amount, deadline, v, r, s);

        // Now the attacker has allowance and can drain tokens at any time
        IERC20(token).transferFrom(victim, attacker, amount);
    }
}
```

### Secure: Permit With Graceful Failure Handling

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC20/extensions/IERC20Permit.sol";
import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

/// @notice Secure pattern: wrap permit in a try-catch so that front-running
/// the permit does not grief the overall operation. If the permit was already
/// executed (by a front-runner or otherwise), the allowance is already set,
/// and transferFrom will succeed regardless.
contract SecurePermitDeposit {
    using SafeERC20 for IERC20;

    IERC20 public token;
    mapping(address => uint256) public balances;

    constructor(address _token) {
        token = IERC20(_token);
    }

    /// @notice Uses try-catch around permit so that:
    /// 1. If permit succeeds: great, allowance is set.
    /// 2. If permit fails (already used by front-runner): allowance was already
    ///    set by the front-runner's call, so transferFrom still works.
    /// This is the pattern recommended by OpenZeppelin's SafeERC20.
    function depositWithPermit(
        uint256 amount,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        // Try to execute permit, but don't revert if it fails
        try IERC20Permit(address(token)).permit(
            msg.sender,
            address(this),
            amount,
            deadline,
            v,
            r,
            s
        ) {} catch {
            // Permit already executed or invalid -- check if allowance exists
            // If a front-runner used our permit, the allowance is already set
        }

        // This will work if allowance >= amount (whether from permit or prior approval)
        token.safeTransferFrom(msg.sender, address(this), amount);
        balances[msg.sender] += amount;
    }

    /// @notice Alternative: also accept pre-approved deposits without permit
    function deposit(uint256 amount) external {
        token.safeTransferFrom(msg.sender, address(this), amount);
        balances[msg.sender] += amount;
    }
}
```

### Using OpenZeppelin's SafeERC20 (v5+)

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/token/ERC20/IERC20.sol";

/// @notice OpenZeppelin v5 added forceApprove() and safePermit() utilities.
/// safePermit() internally handles the permit front-running issue.
contract BestPracticePermitDeposit {
    using SafeERC20 for IERC20;

    IERC20 public token;
    mapping(address => uint256) public balances;

    constructor(address _token) {
        token = IERC20(_token);
    }

    function depositWithPermit(
        uint256 amount,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        // SafeERC20.forceApprove and safePermit handle edge cases
        // including tokens that revert on failed permit
        SafeERC20.safePermit(
            IERC20Permit(address(token)),
            msg.sender,
            address(this),
            amount,
            deadline,
            v,
            r,
            s
        );

        token.safeTransferFrom(msg.sender, address(this), amount);
        balances[msg.sender] += amount;
    }
}
```

## Preventative Techniques

1. **Wrap permit in try-catch**: Always handle permit failures gracefully. If the permit was front-run, the allowance is already set, so `transferFrom` can proceed. OpenZeppelin's `SafeERC20.safePermit()` does this automatically.

2. **Educate users about signature risks**: Permit signatures look like harmless "sign this message" popups in wallets. Users should be trained to carefully inspect EIP-712 typed data signatures, paying attention to the `spender` and `value` fields.

3. **Use short deadlines**: Never sign permits with `deadline = type(uint256).max`. Use short deadlines (minutes to hours) to limit the window of exploitation.

4. **Limit approval amounts**: Sign permits for the exact amount needed, not unlimited amounts.

5. **Use wallet-native signature inspection**: Modern wallets (MetaMask, Rabby) now decode and display permit signatures. Encourage users to use wallets that show what they are actually approving.

6. **Token-side: implement permit correctly**: Token developers should follow EIP-2612 exactly, using proper EIP-712 domain separators including `chainId` and `verifyingContract` to prevent cross-chain and cross-contract replay.

7. **Monitor and revoke**: Users should periodically review and revoke outstanding token approvals using tools like Revoke.cash.

## Real-World Incidents

- **OpenSea signature phishing (2022-2023)**: Numerous NFT holders lost assets after signing malicious Seaport/Wyvern order signatures that appeared to be benign. While not strictly ERC-2612, the same social engineering principle applies.
- **Permit-based wallet drainers (2023-2024)**: Multiple phishing campaigns (Inferno Drainer, Pink Drainer, Angel Drainer) used ERC-20 permit signatures as their primary mechanism. Users visiting phishing sites were prompted to sign permit messages granting token approvals to drainer contracts, which then swept all permitted tokens.
- **Permit2 considerations**: Uniswap's Permit2 contract introduced a universal permit system. While it consolidates approvals, a single Permit2 approval to a malicious spender can drain all tokens that the user has approved to Permit2.

#

- [EIP-2612: Permit Extension](https://eips.ethereum.org/EIPS/eip-2612)
- [OpenZeppelin: SafeERC20 and Permit](https://docs.openzeppelin.com/contracts/4.x/api/token/erc20#SafeERC20)
- [Trust Wallet: Permit Signature Phishing](https://trustwallet.com/blog/token-approval-security)
- [Uniswap Permit2](https://blog.uniswap.org/permit2-and-universal-router)
- [Revoke.cash: Token Approval Checker](https://revoke.cash/)
