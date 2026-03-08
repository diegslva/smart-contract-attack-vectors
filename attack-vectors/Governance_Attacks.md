# Governance Attacks

Governance attacks exploit the on-chain voting mechanisms of DAOs and DeFi protocols to pass malicious proposals, drain treasuries, or modify critical protocol parameters. Because governance systems are designed to give token holders control over protocol upgrades, treasury funds, and parameter changes, they represent extremely high-value attack surfaces. An attacker who can accumulate enough voting power -- even temporarily -- can execute arbitrary code through the governance system with full protocol permissions.

Common governance attack vectors include:
- **Flash loan governance**: Borrowing tokens to meet proposal/voting thresholds within a single transaction or snapshot window.
- **Vote buying and dark DAOs**: Off-chain or on-chain bribery to influence voters.
- **Low-quorum exploitation**: Passing proposals when voter participation is low.
- **Malicious proposal payload**: Hiding destructive actions in complex proposal calldata.
- **Timelock bypass or manipulation**: Exploiting gaps in the proposal-to-execution pipeline.
- **Governance takeover via token accumulation**: Gradually accumulating tokens to gain majority control.

## Example

### Vulnerable Governance: No Snapshot, Susceptible to Flash Loans

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";

/// @notice A simplified governance contract vulnerable to flash loan attacks.
/// The flaw: voting power is based on CURRENT token balance at the time of
/// voting, not a historical snapshot. An attacker can flash-loan tokens,
/// vote, and return them in the same transaction.
contract VulnerableGovernance {
    IERC20 public token;
    uint256 public proposalCount;
    uint256 public quorum; // minimum votes needed

    struct Proposal {
        address target;
        bytes callData;
        uint256 forVotes;
        uint256 againstVotes;
        uint256 endTime;
        bool executed;
        mapping(address => bool) hasVoted;
    }

    mapping(uint256 => Proposal) public proposals;

    constructor(address _token, uint256 _quorum) {
        token = IERC20(_token);
        quorum = _quorum;
    }

    function propose(address target, bytes calldata callData) external returns (uint256) {
        // No minimum token holding required to propose!
        uint256 id = proposalCount++;
        Proposal storage p = proposals[id];
        p.target = target;
        p.callData = callData;
        p.endTime = block.timestamp + 3 days;
        return id;
    }

    /// @notice VULNERABLE: Uses current balance, not a snapshot
    function vote(uint256 proposalId, bool support) external {
        Proposal storage p = proposals[proposalId];
        require(block.timestamp < p.endTime, "Voting ended");
        require(!p.hasVoted[msg.sender], "Already voted");

        // Voting power = current token balance (flash-loanable!)
        uint256 weight = token.balanceOf(msg.sender);
        require(weight > 0, "No voting power");

        p.hasVoted[msg.sender] = true;
        if (support) {
            p.forVotes += weight;
        } else {
            p.againstVotes += weight;
        }
    }

    function execute(uint256 proposalId) external {
        Proposal storage p = proposals[proposalId];
        require(block.timestamp >= p.endTime, "Voting not ended");
        require(!p.executed, "Already executed");
        require(p.forVotes >= quorum, "Quorum not reached");
        require(p.forVotes > p.againstVotes, "Proposal rejected");

        p.executed = true;
        // This executes arbitrary calldata with governance contract's permissions
        (bool success, ) = p.target.call(p.callData);
        require(success, "Execution failed");
    }
}
```

**Attack scenario:**
1. Attacker takes a flash loan of governance tokens.
2. Calls `vote()` -- voting power is based on current balance, which is now massive.
3. Returns the flash loan, all within one transaction.
4. After the voting period ends, calls `execute()` to drain the treasury.

### Secure Governance Implementation

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC20/extensions/ERC20Votes.sol";
import "@openzeppelin/contracts/governance/TimelockController.sol";

/// @notice A more secure governance contract using vote snapshots,
/// proposal thresholds, and a timelock for execution.
contract SecureGovernance {
    ERC20Votes public token;
    TimelockController public timelock;

    uint256 public proposalCount;
    uint256 public quorum;
    uint256 public proposalThreshold; // minimum tokens to create proposal
    uint256 public votingDelay;       // blocks after proposal before voting starts
    uint256 public votingPeriod;      // duration of voting

    struct Proposal {
        address proposer;
        address target;
        bytes callData;
        uint256 forVotes;
        uint256 againstVotes;
        uint256 snapshotBlock;     // voting power is locked at this block
        uint256 startTime;
        uint256 endTime;
        bool queued;
        bool executed;
        mapping(address => bool) hasVoted;
    }

    mapping(uint256 => Proposal) public proposals;

    constructor(
        address _token,
        address payable _timelock,
        uint256 _quorum,
        uint256 _proposalThreshold,
        uint256 _votingDelay,
        uint256 _votingPeriod
    ) {
        token = ERC20Votes(_token);
        timelock = TimelockController(_timelock);
        quorum = _quorum;
        proposalThreshold = _proposalThreshold;
        votingDelay = _votingDelay;
        votingPeriod = _votingPeriod;
    }

    function propose(address target, bytes calldata callData) external returns (uint256) {
        // Require proposer to hold minimum tokens (prevents spam & low-stake proposals)
        require(
            token.getVotes(msg.sender) >= proposalThreshold,
            "Below proposal threshold"
        );

        uint256 id = proposalCount++;
        Proposal storage p = proposals[id];
        p.proposer = msg.sender;
        p.target = target;
        p.callData = callData;
        // Snapshot is taken at a PAST block -- cannot be manipulated by flash loans
        p.snapshotBlock = block.number - 1;
        p.startTime = block.timestamp + votingDelay;
        p.endTime = block.timestamp + votingDelay + votingPeriod;
        return id;
    }

    /// @notice Uses historical voting power from snapshot block
    function vote(uint256 proposalId, bool support) external {
        Proposal storage p = proposals[proposalId];
        require(block.timestamp >= p.startTime, "Voting not started");
        require(block.timestamp < p.endTime, "Voting ended");
        require(!p.hasVoted[msg.sender], "Already voted");

        // getPastVotes returns voting power at a HISTORICAL block
        // Flash loans cannot affect past state!
        uint256 weight = token.getPastVotes(msg.sender, p.snapshotBlock);
        require(weight > 0, "No voting power at snapshot");

        p.hasVoted[msg.sender] = true;
        if (support) {
            p.forVotes += weight;
        } else {
            p.againstVotes += weight;
        }
    }

    /// @notice Proposals must be queued through a timelock before execution
    function queue(uint256 proposalId) external {
        Proposal storage p = proposals[proposalId];
        require(block.timestamp >= p.endTime, "Voting not ended");
        require(p.forVotes >= quorum, "Quorum not reached");
        require(p.forVotes > p.againstVotes, "Rejected");
        require(!p.queued, "Already queued");

        p.queued = true;
        // Queue in timelock -- adds mandatory delay before execution
        timelock.schedule(
            p.target,
            0,
            p.callData,
            bytes32(0),
            bytes32(proposalId),
            timelock.getMinDelay()
        );
    }

    function execute(uint256 proposalId) external {
        Proposal storage p = proposals[proposalId];
        require(p.queued, "Not queued");
        require(!p.executed, "Already executed");

        p.executed = true;
        timelock.execute(
            p.target,
            0,
            p.callData,
            bytes32(0),
            bytes32(proposalId)
        );
    }
}
```

## Preventative Techniques

1. **Vote snapshots (ERC20Votes)**: Always use historical token balances for voting power. OpenZeppelin's `ERC20Votes` extension provides `getPastVotes()` which returns the delegated voting power at a specific past block, making flash loan manipulation impossible.

2. **Proposal thresholds**: Require proposers to hold a minimum token amount (e.g., 1% of supply) to prevent spam and low-cost malicious proposals.

3. **Timelock on execution**: Route all governance actions through a `TimelockController` with a meaningful delay (e.g., 24-48 hours), giving the community time to review and potentially veto malicious proposals.

4. **Voting delay**: Insert a gap between proposal creation and voting start so token holders have time to delegate and prepare.

5. **Quorum requirements**: Set meaningful quorum thresholds that scale with token supply to prevent low-participation attacks.

6. **Proposal review and guardian roles**: Include a guardian or security council that can cancel clearly malicious proposals during the timelock period.

7. **Vote delegation**: Encourage vote delegation to engaged participants to maintain higher effective participation and make quorum attacks harder.

## Real-World Incidents

- **Beanstalk (April 2022)**: $182M stolen. The attacker used a flash loan to acquire enough governance tokens (STALK) to pass a malicious governance proposal that drained the protocol's funds -- all in a single transaction. The protocol did not use snapshot-based voting.
- **Build Finance DAO (February 2022)**: An attacker accumulated enough BUILD tokens to pass a proposal transferring the DAO's treasury and minting privileges to themselves.
- **Tornado Cash Governance (May 2023)**: An attacker deployed a malicious proposal that appeared benign but contained a `selfdestruct`-and-redeploy pattern. After the proposal was approved and executed, the attacker used it to grant themselves 1.2M TORN tokens, taking control of governance.
- **Mango Markets (October 2022)**: Avraham Eisenberg manipulated MNGO token price via oracle manipulation to borrow $116M from the protocol, then used governance to negotiate a "bug bounty" settlement.

#

- [Rekt News: Beanstalk](https://rekt.news/beanstalk-rekt/)
- [OpenZeppelin: Governor Documentation](https://docs.openzeppelin.com/contracts/4.x/governance)
- [Flashbots: Governance Extractable Value](https://writings.flashbots.net/)
- [Tornado Cash Governance Attack Analysis](https://news.bitcoin.com/tornado-cash-governance-attack/)
