# MEV and Advanced Frontrunning

Maximal Extractable Value (MEV) refers to the profit that block producers (or searchers who bid for transaction ordering) can extract by arbitrarily reordering, inserting, or censoring transactions within a block. While basic frontrunning (seeing a pending transaction and placing a competing one ahead of it) is a well-known attack, the MEV ecosystem has evolved into a sophisticated landscape of extraction strategies that go far beyond simple sandwich attacks.

Advanced MEV strategies include:
- **Just-In-Time (JIT) Liquidity**: Providing concentrated liquidity right before a large swap and removing it immediately after, capturing the fees.
- **Multi-block MEV**: Coordinating extraction strategies across multiple consecutive blocks (especially relevant with proposer-builder separation).
- **Cross-domain MEV**: Extracting value across L1, L2s, and sidechains simultaneously.
- **Liquidation sniping**: Monitoring positions that are about to become undercollateralized and racing to be the liquidator.
- **Backrunning**: Placing a transaction immediately after a known future state change (e.g., a large oracle update or governance action).
- **Time-bandit attacks**: Reorging the chain to re-extract past MEV opportunities.
- **Generalized frontrunning**: Copying any profitable transaction from the mempool and replacing the sender.

## Example

### Vulnerable: Contract Susceptible to Generalized Frontrunning

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice A vulnerable reward contract where anyone can claim a bounty by
/// providing the solution to a puzzle. Because the solution is submitted
/// in cleartext to the mempool, searchers can copy it.
contract VulnerablePuzzleReward {
    bytes32 public challengeHash;
    uint256 public reward;
    bool public solved;

    constructor(bytes32 _challengeHash) payable {
        challengeHash = _challengeHash;
        reward = msg.value;
    }

    /// @notice VULNERABLE: The solution is visible in the mempool before inclusion.
    /// A frontrunner can see the pending tx, copy the solution, and submit it
    /// with a higher gas price.
    function solve(string calldata solution) external {
        require(!solved, "Already solved");
        require(keccak256(abi.encodePacked(solution)) == challengeHash, "Wrong");

        solved = true;
        (bool sent, ) = msg.sender.call{value: reward}("");
        require(sent, "Transfer failed");
    }
}
```

### Vulnerable: DEX Without Slippage Protection or Commit-Reveal

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice A simplified AMM swap function vulnerable to sandwich attacks
/// and JIT liquidity extraction.
contract VulnerableAMM {
    uint256 public reserveA;
    uint256 public reserveB;

    /// @notice VULNERABLE: No minimum output amount parameter.
    /// Searchers can sandwich this trade by:
    /// 1. Buying tokenB before this tx (raising the price)
    /// 2. Letting this tx execute at the worse price
    /// 3. Selling tokenB after (profiting from the price impact)
    function swapAForB(uint256 amountA) external {
        uint256 amountB = (amountA * reserveB) / (reserveA + amountA);

        // No minimum output check!
        reserveA += amountA;
        reserveB -= amountB;

        // transfer tokens...
    }
}
```

### MEV-Resistant Patterns

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Commit-reveal scheme to prevent frontrunning of puzzle solutions
contract SecurePuzzleReward {
    bytes32 public challengeHash;
    uint256 public reward;
    bool public solved;

    struct Commitment {
        bytes32 commitHash;
        uint256 commitBlock;
    }

    mapping(address => Commitment) public commitments;
    uint256 public constant REVEAL_DELAY = 2; // blocks

    constructor(bytes32 _challengeHash) payable {
        challengeHash = _challengeHash;
        reward = msg.value;
    }

    /// @notice Phase 1: Commit a hash of (solution + sender + salt)
    /// The actual solution is hidden from mempool observers.
    function commit(bytes32 commitHash) external {
        commitments[msg.sender] = Commitment({
            commitHash: commitHash,
            commitBlock: block.number
        });
    }

    /// @notice Phase 2: Reveal the solution after a delay.
    /// Even if someone sees the commit, they cannot extract the solution from the hash.
    function reveal(string calldata solution, bytes32 salt) external {
        require(!solved, "Already solved");

        Commitment storage c = commitments[msg.sender];
        require(c.commitBlock > 0, "No commitment");
        require(block.number >= c.commitBlock + REVEAL_DELAY, "Too early");

        // Verify the commitment matches
        require(
            keccak256(abi.encodePacked(solution, msg.sender, salt)) == c.commitHash,
            "Invalid reveal"
        );

        // Verify the solution
        require(keccak256(abi.encodePacked(solution)) == challengeHash, "Wrong");

        solved = true;
        (bool sent, ) = msg.sender.call{value: reward}("");
        require(sent, "Transfer failed");
    }
}

/// @notice AMM with proper slippage protection and deadline
contract SecureAMM {
    uint256 public reserveA;
    uint256 public reserveB;

    /// @notice Slippage protection via minAmountOut prevents sandwich profitability.
    /// Deadline prevents stale transactions from being included later at a bad price.
    function swapAForB(
        uint256 amountA,
        uint256 minAmountOut,
        uint256 deadline
    ) external {
        require(block.timestamp <= deadline, "Transaction expired");

        uint256 amountB = (amountA * reserveB) / (reserveA + amountA);
        require(amountB >= minAmountOut, "Slippage exceeded");

        reserveA += amountA;
        reserveB -= amountB;

        // transfer tokens...
    }
}
```

### Private Transaction Submission Pattern

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Example of a contract that integrates with private mempools
/// by supporting meta-transactions. Users sign their intent off-chain,
/// and a relayer submits it through Flashbots or a similar private channel.
contract MEVProtectedSwap {
    mapping(address => uint256) public nonces;

    struct SwapOrder {
        address user;
        address tokenIn;
        address tokenOut;
        uint256 amountIn;
        uint256 minAmountOut;
        uint256 deadline;
        uint256 nonce;
    }

    /// @notice A relayer submits the signed order through a private channel
    /// (e.g., Flashbots Protect), preventing mempool visibility.
    function executeSignedSwap(
        SwapOrder calldata order,
        bytes calldata signature
    ) external {
        require(block.timestamp <= order.deadline, "Expired");
        require(order.nonce == nonces[order.user], "Invalid nonce");

        bytes32 orderHash = keccak256(abi.encode(order));
        address signer = recoverSigner(orderHash, signature);
        require(signer == order.user, "Invalid signature");

        nonces[order.user]++;

        // Execute the swap with slippage protection
        uint256 amountOut = _executeSwap(
            order.tokenIn,
            order.tokenOut,
            order.amountIn
        );
        require(amountOut >= order.minAmountOut, "Slippage exceeded");
    }

    function _executeSwap(address, address, uint256) internal returns (uint256) {
        // swap logic...
        return 0;
    }

    function recoverSigner(bytes32 hash, bytes calldata sig)
        internal pure returns (address)
    {
        bytes32 ethHash = keccak256(
            abi.encodePacked("\x19Ethereum Signed Message:\n32", hash)
        );
        (uint8 v, bytes32 r, bytes32 s) = abi.decode(sig, (uint8, bytes32, bytes32));
        return ecrecover(ethHash, v, r, s);
    }
}
```

## Preventative Techniques

1. **Slippage protection**: Always include `minAmountOut` parameters in swap functions. Users should set tight but reasonable slippage tolerances.

2. **Transaction deadlines**: Include expiry timestamps to prevent stale transactions from being held and included at a disadvantageous time.

3. **Commit-reveal schemes**: For any value-revealing transaction (puzzle solutions, bids, etc.), use a two-phase commit-reveal pattern.

4. **Private transaction submission**: Use services like Flashbots Protect, MEV Blocker, or similar private mempools to submit transactions directly to block builders without mempool exposure.

5. **Batch auctions**: Process orders in batches at a uniform clearing price (as done by CowSwap/CoW Protocol), making ordering within the batch irrelevant.

6. **Frequent batch auctions / order flow auctions**: Use protocols that aggregate user intents and settle them optimally, returning MEV to users rather than letting searchers extract it.

7. **On-chain price oracles with TWAP**: Use time-weighted average prices rather than spot prices to reduce the profitability of single-block manipulation.

8. **MEV-aware contract design**: Avoid designs where transaction ordering creates extractable value. Prefer mechanisms that are order-independent.

## Real-World Context

- **Flashbots**: Founded in 2020, Flashbots created a parallel transaction marketplace (MEV-Boost, MEV-Share) to democratize MEV extraction and reduce its negative externalities (failed transactions, gas wars, chain congestion).
- **MEV-Boost / Proposer-Builder Separation**: After Ethereum's merge (September 2022), MEV-Boost became the standard, with builders constructing blocks and proposers selecting them, formalizing the MEV supply chain.
- **CowSwap / CoW Protocol**: Uses batch auctions and "solvers" to find optimal execution for user trades, returning MEV to traders as price improvement.
- **Estimated MEV extracted**: Over $600M in MEV was extracted on Ethereum in 2022-2023 according to Flashbots data, with sandwich attacks being the largest category.
- **JIT Liquidity on Uniswap V3**: Documented since 2022, JIT liquidity providers add concentrated positions moments before large swaps and remove them immediately after, capturing the majority of swap fees while providing virtually no persistent liquidity.

#

- [Flashbots: MEV Explore](https://explore.flashbots.net/)
- [Ethereum.org: MEV](https://ethereum.org/en/developers/docs/mev/)
- [Flashbots Research: MEV-Boost](https://boost.flashbots.net/)
- [Paradigm: MEV and Me](https://www.paradigm.xyz/2021/02/mev-and-me)
- [CoW Protocol Documentation](https://docs.cow.fi/)
