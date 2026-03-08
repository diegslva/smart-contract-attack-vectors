# Cross-Contract Reentrancy

Cross-contract reentrancy (also called cross-protocol or cross-function reentrancy via shared state) occurs when an attacker exploits shared mutable state between multiple contracts or protocols. Unlike classic single-contract reentrancy -- where the attacker re-enters the same function -- cross-contract reentrancy exploits the fact that Contract A's state update is incomplete when an external call transfers execution to the attacker, who then calls Contract B, which reads Contract A's stale (inconsistent) state.

This is particularly insidious because:
- Each individual contract may have proper reentrancy guards on its own functions.
- The vulnerability exists in the *composition* of contracts, not in any single one.
- Standard `nonReentrant` modifiers only protect the contract that uses them, not other contracts reading its state.
- DeFi composability means protocols routinely read each other's state, creating implicit dependencies.

## Example

### Vulnerable: Two Contracts Sharing State via a Common Token

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/security/ReentrancyGuard.sol";
import "@openzeppelin/contracts/token/ERC20/IERC20.sol";

/// @notice A lending pool where users deposit ETH and receive pool tokens.
/// Has a nonReentrant guard on withdraw -- but the vulnerability is in how
/// OTHER contracts read its state during the withdraw's external call.
contract LendingPool is ReentrancyGuard {
    mapping(address => uint256) public deposits;
    uint256 public totalDeposits;

    IERC20 public poolToken; // represents shares in the pool

    constructor(address _poolToken) {
        poolToken = IERC20(_poolToken);
    }

    function deposit() external payable nonReentrant {
        deposits[msg.sender] += msg.value;
        totalDeposits += msg.value;
        // Mint pool tokens to depositor
        // poolToken.mint(msg.sender, msg.value);
    }

    /// @notice Withdraw has a reentrancy guard, BUT:
    /// 1. The deposits mapping is updated AFTER the ETH transfer
    /// 2. During the ETH transfer, the attacker can call OTHER contracts
    ///    that read this contract's deposits/totalDeposits (which are stale)
    function withdraw(uint256 amount) external nonReentrant {
        require(deposits[msg.sender] >= amount, "Insufficient");

        // External call BEFORE state update
        (bool sent, ) = msg.sender.call{value: amount}("");
        require(sent, "Transfer failed");

        // State updated AFTER call -- any contract that read deposits[]
        // during the callback saw stale values
        deposits[msg.sender] -= amount;
        totalDeposits -= amount;
    }

    /// @notice View function used by PriceOracle and other protocols
    function getUserDeposit(address user) external view returns (uint256) {
        return deposits[user];
    }

    function getTotalDeposits() external view returns (uint256) {
        return totalDeposits;
    }
}

/// @notice A separate contract that uses LendingPool's state to determine
/// a user's borrowing power. Has its OWN reentrancy guard, but that doesn't
/// help -- the stale data comes from LendingPool.
contract BorrowingContract is ReentrancyGuard {
    LendingPool public lendingPool;
    IERC20 public borrowToken;

    mapping(address => uint256) public borrowed;

    constructor(address _pool, address _borrowToken) {
        lendingPool = LendingPool(_pool);
        borrowToken = IERC20(_borrowToken);
    }

    /// @notice Allows borrowing based on deposit in LendingPool.
    /// VULNERABLE: During LendingPool.withdraw()'s external call,
    /// getUserDeposit() returns the pre-withdrawal amount.
    /// The attacker can borrow here using collateral they're in the process
    /// of withdrawing.
    function borrow(uint256 amount) external nonReentrant {
        uint256 collateral = lendingPool.getUserDeposit(msg.sender);
        uint256 maxBorrow = collateral / 2; // 50% LTV

        require(borrowed[msg.sender] + amount <= maxBorrow, "Exceeds limit");
        borrowed[msg.sender] += amount;
        borrowToken.transfer(msg.sender, amount);
    }
}

/// @notice The attacker contract
contract CrossContractAttacker {
    LendingPool public pool;
    BorrowingContract public borrowing;

    constructor(address _pool, address _borrowing) {
        pool = LendingPool(_pool);
        borrowing = BorrowingContract(_borrowing);
    }

    function attack() external payable {
        // Step 1: Deposit ETH into the lending pool
        pool.deposit{value: msg.value}();

        // Step 2: Withdraw -- triggers callback via ETH transfer
        pool.withdraw(msg.value);
    }

    receive() external payable {
        // Step 3: During the pool's withdraw (before state update),
        // the pool still shows our full deposit balance.
        // Borrow against the "phantom" collateral!
        borrowing.borrow(msg.value / 2);

        // Result: We got our ETH back AND borrowed tokens against
        // collateral that no longer exists.
    }
}
```

### Vulnerable: Cross-Protocol via ERC-777 Token Hooks

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice A DEX that swaps ERC-777 tokens.
/// ERC-777 tokens have send/receive hooks that allow reentrant callbacks.
contract VulnerableDEX is ReentrancyGuard {
    mapping(address => mapping(address => uint256)) public balances;

    /// @notice Swap tokenA for tokenB.
    /// The reentrancy guard prevents re-entering this function,
    /// but the ERC-777 hook allows calling OTHER protocols.
    function swap(
        address tokenA,
        address tokenB,
        uint256 amountA
    ) external nonReentrant {
        uint256 amountB = getPrice(tokenA, tokenB, amountA);

        // Transfer tokenA FROM user (ERC-777 tokensToSend hook fires)
        IERC20(tokenA).transferFrom(msg.sender, address(this), amountA);

        // Transfer tokenB TO user (ERC-777 tokensReceived hook fires)
        // During this hook, the DEX state is inconsistent:
        // tokenA received but internal accounting not yet updated
        IERC20(tokenB).transfer(msg.sender, amountB);

        // Update internal balances AFTER transfers
        balances[address(this)][tokenA] += amountA;
        balances[address(this)][tokenB] -= amountB;
    }

    function getPrice(address, address, uint256 amountA) public view returns (uint256) {
        return amountA; // simplified 1:1
    }
}
```

### Secure: Global Lock Pattern and Checks-Effects-Interactions

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/security/ReentrancyGuard.sol";

/// @notice Approach 1: Shared global reentrancy lock across cooperating contracts.
/// Both the LendingPool and BorrowingContract check the same lock.
contract GlobalLock {
    bool public locked;

    modifier globalNonReentrant() {
        require(!locked, "Globally locked");
        locked = true;
        _;
        locked = false;
    }

    function isLocked() external view returns (bool) {
        return locked;
    }
}

contract SecureLendingPool {
    GlobalLock public globalLock;
    mapping(address => uint256) public deposits;
    uint256 public totalDeposits;

    constructor(address _lock) {
        globalLock = GlobalLock(_lock);
    }

    function deposit() external payable {
        // Use global lock
        require(!globalLock.isLocked(), "Locked");
        deposits[msg.sender] += msg.value;
        totalDeposits += msg.value;
    }

    /// @notice Checks-effects-interactions: update state BEFORE external call
    function withdraw(uint256 amount) external {
        require(!globalLock.isLocked(), "Locked");
        require(deposits[msg.sender] >= amount, "Insufficient");

        // EFFECTS FIRST: update state before external call
        deposits[msg.sender] -= amount;
        totalDeposits -= amount;

        // INTERACTION: external call after state is consistent
        (bool sent, ) = msg.sender.call{value: amount}("");
        require(sent, "Transfer failed");
    }

    function getUserDeposit(address user) external view returns (uint256) {
        return deposits[user];
    }
}

contract SecureBorrowingContract {
    GlobalLock public globalLock;
    SecureLendingPool public lendingPool;

    mapping(address => uint256) public borrowed;

    constructor(address _lock, address _pool) {
        globalLock = GlobalLock(_lock);
        lendingPool = SecureLendingPool(_pool);
    }

    /// @notice Checks the global lock to ensure no other protocol
    /// is mid-execution when we read state.
    function borrow(uint256 amount) external {
        require(!globalLock.isLocked(), "Source protocol is mid-execution");

        uint256 collateral = lendingPool.getUserDeposit(msg.sender);
        uint256 maxBorrow = collateral / 2;

        require(borrowed[msg.sender] + amount <= maxBorrow, "Exceeds limit");
        borrowed[msg.sender] += amount;
        // transfer tokens...
    }
}
```

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Approach 2: Strict checks-effects-interactions prevents the issue
/// at the source. If LendingPool always updates state before external calls,
/// downstream readers always see consistent state.
contract StrictCEILendingPool {
    mapping(address => uint256) public deposits;
    uint256 public totalDeposits;

    function withdraw(uint256 amount) external {
        require(deposits[msg.sender] >= amount, "Insufficient");

        // ALL state changes BEFORE any external call
        deposits[msg.sender] -= amount;
        totalDeposits -= amount;

        // Now any contract reading our state during the callback
        // sees the post-withdrawal values -- consistent!
        (bool sent, ) = msg.sender.call{value: amount}("");
        require(sent, "Transfer failed");
    }

    function getUserDeposit(address user) external view returns (uint256) {
        return deposits[user];
    }
}
```

## Preventative Techniques

1. **Strict Checks-Effects-Interactions (CEI)**: The most fundamental defense. Always update ALL state variables before making ANY external call. This ensures that any contract reading your state during a callback sees consistent, post-update values.

2. **Global/shared reentrancy locks**: When multiple contracts in a protocol share state, use a single global lock that all contracts check. Curve Finance implemented this pattern after the Vyper reentrancy exploit.

3. **Consumer-side lock checks**: Protocols that read state from external contracts should check whether the source is mid-execution (i.e., its reentrancy lock is engaged) before trusting the data.

4. **Avoid ERC-777 and tokens with transfer hooks**: Where possible, use standard ERC-20 tokens without hooks. If you must support ERC-777 or ERC-1155 (which has receiver hooks), audit all callback paths.

5. **Protocol-level reentrancy analysis**: During audits, map the full call graph including cross-protocol interactions. Identify all points where external calls occur and what state is readable at those points.

6. **Transient storage locks (EIP-1153)**: With Solidity 0.8.24+, transient storage can be used for gas-efficient cross-contract reentrancy locks that automatically reset at the end of the transaction.

## Real-World Incidents

- **Curve/Vyper Reentrancy (July 2023)**: A Vyper compiler bug caused reentrancy locks to malfunction in several Curve pools. The attacker exploited cross-function reentrancy within Curve pools, draining approximately $70M. While this was a compiler-level bug, it highlighted how reentrancy in composable DeFi can cascade.
- **Fei Protocol / Rari Capital (April 2022)**: $80M was drained through cross-contract reentrancy. The attacker used reentrant calls across multiple Fei/Rari pool contracts that shared state but had independent reentrancy guards.
- **Lendf.Me (April 2020)**: $25M exploited via ERC-777 reentrancy. The ERC-777 token hook allowed the attacker to re-enter the lending protocol during a token transfer, manipulating balances across functions.

#

- [OpenZeppelin: Reentrancy After Istanbul](https://blog.openzeppelin.com/reentrancy-after-istanbul/)
- [Curve Vyper Reentrancy Post-Mortem](https://hackmd.io/@LlamaRisk/BJzSKHNjn)
- [Consensys: Cross-Contract Reentrancy](https://consensys.github.io/smart-contract-best-practices/attacks/reentrancy/)
- [Trail of Bits: Not All Bugs Are Created Equal](https://blog.trailofbits.com/)
