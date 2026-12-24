// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title QuantaPaySingleSwapEscrow — Single-Use Ephemeral HTLC Implementation (EIP-1167 Target)
/// @notice Each cross-chain swap gets its OWN brand-new, deterministic CREATE2 contract address
///         so there is NO single shared pool address that chain analytics or stablecoin issuers
///         can pre-blacklist. Supports native ETH/POL (`token == address(0)`) and any ERC-20
///         (`LUSD`, `DAI`, `USDC`, `EURC`, `USDT`) on external EVM L1/L2 rails (e.g., Ethereum, Base,
///         Arbitrum, Optimism, Polygon) while QuantaPay itself remains 100% pure L1.
contract QuantaPaySingleSwapEscrow {
    uint8 public constant STATE_EMPTY = 0;
    uint8 public constant STATE_OPEN = 1;
    uint8 public constant STATE_CLAIMED = 2;
    uint8 public constant STATE_REFUNDED = 3;
    /// @notice Minimum on-chain timelock floor (`30 minutes`); Mainnet swaps should use >= 6-24h margins
    ///         against external Ethereum L2 sequencer downtime.
    uint256 public constant MIN_REFUND_DELAY = 30 minutes;

    address public sender;
    address public recipient;
    address public token; // address(0) => Native ETH / POL
    uint256 public amount;
    bytes32 public hashLock;
    uint256 public refundTime;
    bytes32 public qtpSwapId;
    bytes32 public preimage;
    uint8 public state;

    uint256 private _reentrancyLock;

    event EscrowInitialized(
        address indexed sender,
        address indexed recipient,
        address token,
        uint256 amount,
        bytes32 indexed hashLock,
        uint256 refundTime,
        bytes32 qtpSwapId
    );
    event EscrowClaimed(address indexed recipient, bytes32 indexed hashLock, bytes32 preimage);
    event EscrowRefunded(address indexed sender, bytes32 indexed hashLock);

    /// @dev Lock the implementation template itself so nobody can ever initialize the blueprint.
    constructor() {
        state = STATE_REFUNDED;
    }

    modifier nonReentrant() {
        require(_reentrancyLock != 2, "REENTRANT");
        _reentrancyLock = 2;
        _;
        _reentrancyLock = 1;
    }

    receive() external payable {
        revert("USE_FACTORY");
    }

    /// @notice Atomically initializes a fresh EIP-1167 clone inside the factory deployment tx.
    function initialize(
        address _sender,
        address _recipient,
        address _token,
        uint256 _amount,
        bytes32 _hashLock,
        uint256 _refundTime,
        bytes32 _qtpSwapId
    ) external payable {
        require(state == STATE_EMPTY, "ALREADY_INITIALIZED");
        require(_sender != address(0) && _recipient != address(0), "ZERO_ADDR");
        require(_amount > 0, "ZERO_AMOUNT");
        require(_hashLock != bytes32(0), "ZERO_HASHLOCK");
        require(_refundTime >= block.timestamp + MIN_REFUND_DELAY, "REFUND_TOO_SOON");

        if (_token == address(0)) {
            require(msg.value == _amount, "ETH_VALUE_MISMATCH");
        } else {
            require(msg.value == 0, "UNEXPECTED_ETH");
            require(_balanceOf(_token, address(this)) >= _amount, "UNFUNDED_ESCROW");
        }

        sender = _sender;
        recipient = _recipient;
        token = _token;
        amount = _amount;
        hashLock = _hashLock;
        refundTime = _refundTime;
        qtpSwapId = _qtpSwapId;
        state = STATE_OPEN;
        _reentrancyLock = 1;

        emit EscrowInitialized(_sender, _recipient, _token, _amount, _hashLock, _refundTime, _qtpSwapId);
    }

    /// @notice Claims funds directly from this one-time escrow by revealing the NIST SHA-256 preimage.
    function claim(bytes32 _preimage) external nonReentrant {
        require(state == STATE_OPEN, "NOT_OPEN");
        require(block.timestamp < refundTime, "SWAP_EXPIRED");
        require(sha256(abi.encodePacked(_preimage)) == hashLock, "INVALID_PREIMAGE");

        state = STATE_CLAIMED;
        preimage = _preimage;

        _payout(token, recipient, amount);
        emit EscrowClaimed(recipient, hashLock, _preimage);
    }

    /// @notice Refunds funds to `sender` once `block.timestamp >= refundTime`.
    function refund() external nonReentrant {
        require(state == STATE_OPEN, "NOT_OPEN");
        require(block.timestamp >= refundTime, "TIMELOCK_ACTIVE");

        state = STATE_REFUNDED;

        _payout(token, sender, amount);
        emit EscrowRefunded(sender, hashLock);
    }

    /// @notice Returns full escrow state in a single eth_call for zero-dependency wallets.
    function getDetails()
        external
        view
        returns (
            address _sender,
            address _recipient,
            address _token,
            uint256 _amount,
            bytes32 _hashLock,
            uint256 _refundTime,
            bytes32 _qtpSwapId,
            bytes32 _preimage,
            uint8 _state
        )
    {
        return (sender, recipient, token, amount, hashLock, refundTime, qtpSwapId, preimage, state);
    }

    function _payout(address _token, address to, uint256 _amount) private {
        if (_token == address(0)) {
            (bool ok, ) = to.call{value: _amount}("");
            require(ok, "ETH_TRANSFER_FAILED");
        } else {
            (bool ok, bytes memory ret) = _token.call(
                abi.encodeWithSelector(0xa9059cbb, to, _amount) // transfer(address,uint256)
            );
            require(ok && (ret.length == 0 || abi.decode(ret, (bool))), "ERC20_TRANSFER_FAILED");
        }
    }

    function _balanceOf(address _token, address account) private view returns (uint256) {
        (bool ok, bytes memory ret) = _token.staticcall(
            abi.encodeWithSelector(0x70a08231, account) // balanceOf(address)
        );
        require(ok && ret.length >= 32, "BALANCE_OF_FAILED");
        return abi.decode(ret, (uint256));
    }
}

/// @title QuantaPayEscrowFactory — Zero-Admin Per-Swap EIP-1167 CREATE2 Minimal Proxy Factory
/// @notice Deploys a unique 45-byte minimal escrow clone per cross-chain atomic swap (~55k gas,
///         <$0.01 on external Ethereum L2s such as Base/Arbitrum; QuantaPay itself stays 100% pure L1).
///         Eliminates any single static pool address; pair with Tier-1 unfreezable ETH/LUSD/DAI for
///         full issuer-freeze resistance.
contract QuantaPayEscrowFactory {
    address public immutable implementation;

    /// @notice First-deployed convenience index mapping SHA-256 hashLock -> escrow (first-write-only to resist griefing).
    mapping(bytes32 => address) public escrowByHashLock;
    /// @notice Terms-bound anti-griefing index: keccak256(hashLock, recipient, token, amount) -> escrow.
    mapping(bytes32 => address) public escrowByTerms;

    event EphemeralEscrowDeployed(
        address indexed escrow,
        bytes32 indexed hashLock,
        bytes32 indexed qtpSwapId,
        address sender,
        address recipient,
        address token,
        uint256 amount,
        uint256 refundTime
    );

    constructor() {
        implementation = address(new QuantaPaySingleSwapEscrow());
    }

    function computeSalt(
        address sender,
        address recipient,
        address token,
        uint256 amount,
        bytes32 hashLock,
        uint256 refundTime,
        bytes32 qtpSwapId
    ) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked(block.chainid, sender, recipient, token, amount, hashLock, refundTime, qtpSwapId)
        );
    }

    function computeTermsKey(
        bytes32 hashLock,
        address recipient,
        address token,
        uint256 amount
    ) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(hashLock, recipient, token, amount));
    }

    /// @notice Anti-griefing lookup bound to exact swap terms (prevents third-party 1-wei hashLock spoofing).
    function lookupEscrowByTerms(
        bytes32 hashLock,
        address recipient,
        address token,
        uint256 amount
    ) external view returns (address) {
        return escrowByTerms[computeTermsKey(hashLock, recipient, token, amount)];
    }

    /// @notice Predicts the exact CREATE2 address of an EIP-1167 minimal proxy clone before deployment.
    function predictEscrow(bytes32 salt) public view returns (address predicted) {
        bytes memory initCode = _cloneCreationCode(implementation);
        bytes32 initHash = keccak256(initCode);
        predicted = address(
            uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, initHash))))
        );
    }

    /// @notice Deploys and atomically funds a one-time native ETH/POL escrow via CREATE2.
    function deployETHEscrow(
        address recipient,
        bytes32 hashLock,
        uint256 refundTime,
        bytes32 qtpSwapId
    ) external payable returns (address escrow) {
        require(msg.value > 0, "ZERO_AMOUNT");
        bytes32 salt = computeSalt(msg.sender, recipient, address(0), msg.value, hashLock, refundTime, qtpSwapId);
        escrow = _deployClone(salt);
        if (escrowByHashLock[hashLock] == address(0)) {
            escrowByHashLock[hashLock] = escrow;
        }
        bytes32 termsKey = computeTermsKey(hashLock, recipient, address(0), msg.value);
        address prevEscrow = escrowByTerms[termsKey];
        if (prevEscrow == address(0) ||
            QuantaPaySingleSwapEscrow(payable(prevEscrow)).state() == 3 ||
            (QuantaPaySingleSwapEscrow(payable(prevEscrow)).state() == 1 &&
                block.timestamp >= QuantaPaySingleSwapEscrow(payable(prevEscrow)).refundTime())) {
            escrowByTerms[termsKey] = escrow;
        }

        QuantaPaySingleSwapEscrow(payable(escrow)).initialize{value: msg.value}(
            msg.sender, recipient, address(0), msg.value, hashLock, refundTime, qtpSwapId
        );

        emit EphemeralEscrowDeployed(
            escrow, hashLock, qtpSwapId, msg.sender, recipient, address(0), msg.value, refundTime
        );
    }

    /// @notice Deploys and atomically funds a one-time ERC-20 (LUSD / DAI / USDC / USDT) escrow via CREATE2.
    ///         Caller must approve this factory for `amount` beforehand; tokens move directly from
    ///         caller to the brand-new ephemeral `escrow` address (never pooled in the factory!).
    function deployERC20Escrow(
        address recipient,
        address token,
        uint256 amount,
        bytes32 hashLock,
        uint256 refundTime,
        bytes32 qtpSwapId
    ) external returns (address escrow) {
        require(token != address(0) && token.code.length > 0, "INVALID_TOKEN");
        require(amount > 0, "ZERO_AMOUNT");

        bytes32 salt = computeSalt(msg.sender, recipient, token, amount, hashLock, refundTime, qtpSwapId);
        escrow = _deployClone(salt);
        if (escrowByHashLock[hashLock] == address(0)) {
            escrowByHashLock[hashLock] = escrow;
        }
        bytes32 termsKey = computeTermsKey(hashLock, recipient, token, amount);
        address prevEscrow = escrowByTerms[termsKey];
        if (prevEscrow == address(0) ||
            QuantaPaySingleSwapEscrow(payable(prevEscrow)).state() == 3 ||
            (QuantaPaySingleSwapEscrow(payable(prevEscrow)).state() == 1 &&
                block.timestamp >= QuantaPaySingleSwapEscrow(payable(prevEscrow)).refundTime())) {
            escrowByTerms[termsKey] = escrow;
        }

        uint256 balBefore = _balanceOf(token, escrow);
        _safeTransferFrom(token, msg.sender, escrow, amount);
        uint256 balAfter = _balanceOf(token, escrow);
        require(balAfter >= balBefore && balAfter - balBefore == amount, "FEE_ON_TRANSFER_UNSUPPORTED");

        QuantaPaySingleSwapEscrow(payable(escrow)).initialize(
            msg.sender, recipient, token, amount, hashLock, refundTime, qtpSwapId
        );

        emit EphemeralEscrowDeployed(
            escrow, hashLock, qtpSwapId, msg.sender, recipient, token, amount, refundTime
        );
    }

    // --- Standard EIP-1167 Minimal Proxy (55-byte creation code -> 45-byte runtime clone) ---

    function _cloneCreationCode(address target) private pure returns (bytes memory) {
        return abi.encodePacked(
            hex"3d602d80600a3d3981f3363d3d373d3d3d363d73",
            bytes20(target),
            hex"5af43d82803e903d91602b57fd5bf3"
        );
    }

    function _deployClone(bytes32 salt) private returns (address instance) {
        bytes memory code = _cloneCreationCode(implementation);
        assembly {
            instance := create2(0, add(code, 0x20), mload(code), salt)
        }
        require(instance != address(0), "CREATE2_FAILED");
    }

    function _balanceOf(address token, address account) private view returns (uint256) {
        (bool ok, bytes memory ret) = token.staticcall(
            abi.encodeWithSelector(0x70a08231, account)
        );
        require(ok && ret.length >= 32, "BALANCE_OF_FAILED");
        return abi.decode(ret, (uint256));
    }

    function _safeTransferFrom(address token, address from, address to, uint256 amount) private {
        (bool ok, bytes memory ret) = token.call(
            abi.encodeWithSelector(0x23b872dd, from, to, amount)
        );
        require(ok && (ret.length == 0 || abi.decode(ret, (bool))), "ERC20_TRANSFER_FROM_FAILED");
    }
}
