// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title QuantaPayHTLC — Trustless Cross-Chain ERC-20 (USDC / USDT) Atomic Swap Escrow
/// @notice Enables non-custodial, zero-bridge, zero-KYC atomic swaps between QuantaPay (QTP)
///         and any EVM ERC-20 stablecoin (USDC, USDT, DAI, etc.) across Base, Arbitrum,
///         Polygon, Optimism, and Ethereum.
///
///         Cryptographic interoperability:
///         - Uses NIST SHA-256 (`sha256(abi.encodePacked(preimage))`, EVM precompile 0x02),
///           which is byte-for-byte identical to QuantaPay `contracts.OpSHA256 (0x31)` and
///           Bitcoin `OP_SHA256`, with 128-bit post-quantum (Grover) preimage security.
///         - SafeERC20 low-level calls support BOTH standard ERC-20 tokens (USDC) and
///           non-standard void-returning tokens such as Ethereum Mainnet USDT
///           (`0xdAC17F958D2ee523a2206206994597C13D831ec7`).
///         - 100% immutable: zero owner/admin keys, zero upgradability, zero protocol fees.
///
///         Asymmetric timelock rule (mandatory for atomic safety):
///         - Maker (who generates `preimage`) locks QTP on QuantaPay with T_QTP (e.g. 2 hours).
///         - Taker verifies the QTP HTLC on-chain, then locks USDC/USDT here with T_EVM < T_QTP
///           (e.g. 1 hour), giving Maker ample buffer to claim USDC/USDT first and giving Taker
///           ample buffer (T_QTP - T_EVM) to read the revealed `preimage` and claim QTP.
contract QuantaPayHTLC {
    enum State {
        Empty,
        Open,
        Claimed,
        Refunded
    }

    struct Swap {
        address sender;
        address recipient;
        address token;
        uint256 amount;
        bytes32 hashLock;
        uint256 refundTime;
        bytes32 qtpSwapId;
        bytes32 preimage;
        State state;
    }

    mapping(bytes32 => Swap) public swaps;
    /// @notice Convenience index from SHA-256 hashLock to the most recent swapId using it.
    mapping(bytes32 => bytes32) public swapByHashLock;

    uint256 private _reentrancyLock = 1;

    event SwapLocked(
        bytes32 indexed swapId,
        bytes32 indexed hashLock,
        bytes32 indexed qtpSwapId,
        address sender,
        address recipient,
        address token,
        uint256 amount,
        uint256 refundTime
    );

    event SwapClaimed(
        bytes32 indexed swapId,
        bytes32 indexed hashLock,
        address indexed recipient,
        bytes32 preimage
    );

    event SwapRefunded(
        bytes32 indexed swapId,
        bytes32 indexed hashLock,
        address indexed sender
    );

    modifier nonReentrant() {
        require(_reentrancyLock == 1, "REENTRANT");
        _reentrancyLock = 2;
        _;
        _reentrancyLock = 1;
    }

    /// @notice Deterministically computes the unique EVM swap ID from its immutable parameters.
    function computeSwapId(
        address sender,
        address recipient,
        address token,
        uint256 amount,
        bytes32 hashLock,
        uint256 refundTime,
        bytes32 qtpSwapId
    ) public pure returns (bytes32) {
        return keccak256(
            abi.encodePacked(sender, recipient, token, amount, hashLock, refundTime, qtpSwapId)
        );
    }

    /// @notice Locks `amount` of ERC-20 `token` (e.g., USDC or USDT) under `hashLock`.
    ///         Caller must have called `token.approve(address(this), amount)` beforehand.
    function lock(
        address recipient,
        address token,
        uint256 amount,
        bytes32 hashLock,
        uint256 refundTime,
        bytes32 qtpSwapId
    ) external nonReentrant returns (bytes32 swapId) {
        require(recipient != address(0), "ZERO_RECIPIENT");
        require(token != address(0) && token.code.length > 0, "INVALID_TOKEN");
        require(amount > 0, "ZERO_AMOUNT");
        require(hashLock != bytes32(0), "ZERO_HASHLOCK");
        require(refundTime > block.timestamp + 60, "REFUND_TOO_SOON");

        swapId = computeSwapId(msg.sender, recipient, token, amount, hashLock, refundTime, qtpSwapId);
        require(swaps[swapId].state == State.Empty, "SWAP_EXISTS");

        // Record state before external token transfer (CEI + balance-delta check).
        swaps[swapId] = Swap({
            sender: msg.sender,
            recipient: recipient,
            token: token,
            amount: amount,
            hashLock: hashLock,
            refundTime: refundTime,
            qtpSwapId: qtpSwapId,
            preimage: bytes32(0),
            state: State.Open
        });
        swapByHashLock[hashLock] = swapId;

        uint256 balBefore = _balanceOf(token, address(this));
        _safeTransferFrom(token, msg.sender, address(this), amount);
        uint256 balAfter = _balanceOf(token, address(this));
        require(balAfter >= balBefore && balAfter - balBefore == amount, "FEE_ON_TRANSFER_UNSUPPORTED");

        emit SwapLocked(swapId, hashLock, qtpSwapId, msg.sender, recipient, token, amount, refundTime);
    }

    /// @notice Claims locked USDC/USDT by revealing the 32-byte `preimage` whose NIST SHA-256
    ///         digest equals `hashLock`. Anyone may relay the transaction; funds ALWAYS go to
    ///         `s.recipient`. Revealing `preimage` atomically unlocks the counterparty QTP HTLC.
    function claim(bytes32 swapId, bytes32 preimage) external nonReentrant {
        Swap storage s = swaps[swapId];
        require(s.state == State.Open, "NOT_OPEN");
        require(block.timestamp < s.refundTime, "SWAP_EXPIRED");
        require(sha256(abi.encodePacked(preimage)) == s.hashLock, "INVALID_PREIMAGE");

        s.state = State.Claimed;
        s.preimage = preimage;

        _safeTransfer(s.token, s.recipient, s.amount);

        emit SwapClaimed(swapId, s.hashLock, s.recipient, preimage);
    }

    /// @notice Refunds locked USDC/USDT back to `s.sender` once `block.timestamp >= s.refundTime`.
    function refund(bytes32 swapId) external nonReentrant {
        Swap storage s = swaps[swapId];
        require(s.state == State.Open, "NOT_OPEN");
        require(block.timestamp >= s.refundTime, "TIMELOCK_ACTIVE");

        s.state = State.Refunded;

        _safeTransfer(s.token, s.sender, s.amount);

        emit SwapRefunded(swapId, s.hashLock, s.sender);
    }

    /// @notice Helper to verify a 32-byte preimage against QuantaPay's `OpSHA256` hash lock.
    function verifyPreimage(bytes32 preimage, bytes32 hashLock) external pure returns (bool) {
        return sha256(abi.encodePacked(preimage)) == hashLock;
    }

    // --- Minimal USDT-safe ERC-20 helpers (supports void return values) ---

    function _balanceOf(address token, address account) private view returns (uint256) {
        (bool ok, bytes memory ret) = token.staticcall(
            abi.encodeWithSelector(0x70a08231, account) // balanceOf(address)
        );
        require(ok && ret.length >= 32, "BALANCE_OF_FAILED");
        return abi.decode(ret, (uint256));
    }

    function _safeTransfer(address token, address to, uint256 amount) private {
        (bool ok, bytes memory ret) = token.call(
            abi.encodeWithSelector(0xa9059cbb, to, amount) // transfer(address,uint256)
        );
        require(ok && (ret.length == 0 || abi.decode(ret, (bool))), "ERC20_TRANSFER_FAILED");
    }

    function _safeTransferFrom(address token, address from, address to, uint256 amount) private {
        (bool ok, bytes memory ret) = token.call(
            abi.encodeWithSelector(0x23b872dd, from, to, amount) // transferFrom(address,address,uint256)
        );
        require(ok && (ret.length == 0 || abi.decode(ret, (bool))), "ERC20_TRANSFER_FROM_FAILED");
    }
}
