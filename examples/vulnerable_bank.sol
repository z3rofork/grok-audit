// SPDX-License-Identifier: MIT
// WARNING: deliberately vulnerable — for demo / testing only. Do not deploy.
pragma solidity ^0.8.20;

contract VulnerableBank {
    mapping(address => uint256) public balances;
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    // Reentrancy: external call happens BEFORE the balance is updated.
    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient");
        (bool ok, ) = msg.sender.call{value: amount}("");
        balances[msg.sender] -= amount;
        require(ok, "transfer failed");
    }

    // tx.origin must not be used for authorization.
    function emergencyWithdraw() external {
        require(tx.origin == owner, "not owner");
        (bool ok, ) = owner.call{value: address(this).balance}("");
        require(ok, "transfer failed");
    }

    // selfdestruct: verify the access control around this.
    function kill() external {
        require(msg.sender == owner, "not owner");
        selfdestruct(payable(owner));
    }

    // block.timestamp is not safe randomness.
    function luckyDraw() external {
        uint256 rand = uint256(
            keccak256(abi.encodePacked(block.timestamp, msg.sender))
        );
        if (rand % 10 == 0) {
            balances[msg.sender] += 1 ether;
        }
    }
}
