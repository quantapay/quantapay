// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title QuantaPayHTLC — Trustless Cross-Chain Native ETH & ERC-20 (LUSD / DAI / USDC / EURC / USDT) Atomic Swap Escrow
/// @notice Enables non-custodial, zero-bridge, zero-KYC atomic swaps between QuantaPay (QTP pure L1)
///         and either unfreezable assets (native ETH, LUSD, DAI) or major stablecoins (USDC, EURC, USDT)
///         across external EVM L1/L2 rails (Base, Arbitrum, Polygon, Optimism, and Ethereum).
///
///         Cryptographic interoperability:
///         - Uses NIST SHA-256 (`sha256(abi.encodePacked(preimage))`, EVM precompile 0x02),
///           which is byte-for-byte identical to QuantaPay `contracts.OpSHA256 (0x31)` and
///           Bitcoin `OP_SHA256`, with 128-bit post-quantum (Grover) preimage security.
///         - Native ETH / POL supported via `lockETH(...)` (`token == address(0)`) with ZERO
///           ERC-20 blacklist risk.
///         - SafeERC20 low-level calls support standard ERC-20s (LUSD, DAI, USDC) AND
///           non-standard void-returning tokens such as Ethereum Mainnet USDT
///           (`0xdAC17F958D2ee523a2206206994597C13D831ec7`).
///         - 100% immutable: zero owner/admin keys, zero upgradability, zero protocol fees.
///         - For maximum censorship resistance (zero single shared contract address), see
///           `QuantaPayEphemeralEscrow.sol` (per-swap EIP-1167 CREATE2 minimal proxy clones).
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
        address token; // address(0) => Native ETH / POL; otherwise ERC-20 token contract
        uint256 amount;
        bytes32 hashLock;
        uint256 refundTime;
        bytes32 qtpSwapId;
        bytes32 preimage;
        State state;
    }

    uint256 public constant MIN_REFUND_DELAY = 30 minutes;

    mapping(bytes32 => Swap) public swaps;
    /// @notice First-locked convenience index from SHA-256 hashLock to swapId (first-write-only).
    mapping(bytes32 => bytes32) public swapByHashLock;
    /// @notice Terms-bound anti-griefing index: keccak256(hashLock, recipient, token, amount) -> swapId.
    mapping(bytes32 => bytes32) public swapByTerms;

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

    receive() external payable {
        revert("USE_LOCK_ETH");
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

    /// @notice Computes the terms-bound lookup key for anti-griefing swap resolution.
    function computeTermsKey(
        bytes32 hashLock,
        address recipient,
        address token,
        uint256 amount
    ) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(hashLock, recipient, token, amount));
    }

    /// @notice Anti-griefing lookup bound to exact swap terms (prevents third-party 1-wei hashLock spoofing).
    function lookupSwapByTerms(
        bytes32 hashLock,
        address recipient,
        address token,
        uint256 amount
    ) external view returns (bytes32) {
        return swapByTerms[computeTermsKey(hashLock, recipient, token, amount)];
    }

    /// @notice Locks native ETH / POL (zero issuer blacklist risk) under `hashLock`.
    function lockETH(
        address recipient,
        bytes32 hashLock,
        uint256 refundTime,
        bytes32 qtpSwapId
    ) external payable nonReentrant returns (bytes32 swapId) {
        require(recipient != address(0), "ZERO_RECIPIENT");
        require(msg.value > 0, "ZERO_AMOUNT");
        require(hashLock != bytes32(0), "ZERO_HASHLOCK");
        require(refundTime >= block.timestamp + MIN_REFUND_DELAY, "REFUND_TOO_SOON");

        swapId = computeSwapId(msg.sender, recipient, address(0), msg.value, hashLock, refundTime, qtpSwapId);
        require(swaps[swapId].state == State.Empty, "SWAP_EXISTS");

        swaps[swapId] = Swap({
            sender: msg.sender,
            recipient: recipient,
            token: address(0),
            amount: msg.value,
            hashLock: hashLock,
            refundTime: refundTime,
            qtpSwapId: qtpSwapId,
            preimage: bytes32(0),
            state: State.Open
        });
        if (swapByHashLock[hashLock] == bytes32(0)) {
            swapByHashLock[hashLock] = swapId;
        }
        bytes32 termsKey = computeTermsKey(hashLock, recipient, address(0), msg.value);
        bytes32 prevSwapId = swapByTerms[termsKey];
        if (prevSwapId == bytes32(0) ||
            swaps[prevSwapId].state == State.Refunded ||
            (swaps[prevSwapId].state == State.Open && block.timestamp >= swaps[prevSwapId].refundTime)) {
            swapByTerms[termsKey] = swapId;
        }

        emit SwapLocked(swapId, hashLock, qtpSwapId, msg.sender, recipient, address(0), msg.value, refundTime);
    }

    /// @notice Locks `amount` of ERC-20 `token` (e.g., LUSD, DAI, USDC, or USDT) under `hashLock`.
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
        require(refundTime >= block.timestamp + MIN_REFUND_DELAY, "REFUND_TOO_SOON");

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
        if (swapByHashLock[hashLock] == bytes32(0)) {
            swapByHashLock[hashLock] = swapId;
        }
        bytes32 termsKey = computeTermsKey(hashLock, recipient, token, amount);
        bytes32 prevSwapId = swapByTerms[termsKey];
        if (prevSwapId == bytes32(0) ||
            swaps[prevSwapId].state == State.Refunded ||
            (swaps[prevSwapId].state == State.Open && block.timestamp >= swaps[prevSwapId].refundTime)) {
            swapByTerms[termsKey] = swapId;
        }

        uint256 balBefore = _balanceOf(token, address(this));
        _safeTransferFrom(token, msg.sender, address(this), amount);
        uint256 balAfter = _balanceOf(token, address(this));
        require(balAfter >= balBefore && balAfter - balBefore == amount, "FEE_ON_TRANSFER_UNSUPPORTED");

        emit SwapLocked(swapId, hashLock, qtpSwapId, msg.sender, recipient, token, amount, refundTime);
    }

    /// @notice Claims locked ETH or ERC-20 by revealing the 32-byte `preimage` whose NIST SHA-256
    ///         digest equals `hashLock`. Anyone may relay; funds ALWAYS go to `s.recipient`.
    function claim(bytes32 swapId, bytes32 preimage) external nonReentrant {
        Swap storage s = swaps[swapId];
        require(s.state == State.Open, "NOT_OPEN");
        require(block.timestamp < s.refundTime, "SWAP_EXPIRED");
        require(sha256(abi.encodePacked(preimage)) == s.hashLock, "INVALID_PREIMAGE");

        s.state = State.Claimed;
        s.preimage = preimage;

        _payout(s.token, s.recipient, s.amount);

        emit SwapClaimed(swapId, s.hashLock, s.recipient, preimage);
    }

    /// @notice Refunds locked ETH or ERC-20 back to `s.sender` once `block.timestamp >= s.refundTime`.
    function refund(bytes32 swapId) external nonReentrant {
        Swap storage s = swaps[swapId];
        require(s.state == State.Open, "NOT_OPEN");
        require(block.timestamp >= s.refundTime, "TIMELOCK_ACTIVE");

        s.state = State.Refunded;
        bytes32 termsKey = computeTermsKey(s.hashLock, s.recipient, s.token, s.amount);
        if (swapByTerms[termsKey] == swapId) {
            delete swapByTerms[termsKey];
        }

        _payout(s.token, s.sender, s.amount);

        emit SwapRefunded(swapId, s.hashLock, s.sender);
    }

    /// @notice Helper to verify a 32-byte preimage against QuantaPay's `OpSHA256` hash lock.
    function verifyPreimage(bytes32 preimage, bytes32 hashLock) external pure returns (bool) {
        return sha256(abi.encodePacked(preimage)) == hashLock;
    }

    // --- Minimal ETH + USDT-safe ERC-20 payout helpers ---

    function _payout(address token, address to, uint256 amount) private {
        if (token == address(0)) {
            (bool ok, ) = to.call{value: amount}("");
            require(ok, "ETH_TRANSFER_FAILED");
        } else {
            _safeTransfer(token, to, amount);
        }
    }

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
