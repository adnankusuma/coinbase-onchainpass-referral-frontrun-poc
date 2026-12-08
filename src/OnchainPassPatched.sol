// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

/*
 ▒█████   ███▄    █  ▄████▄   ██░ ██  ▄▄▄       ██▓ ███▄    █     ██▓███   ▄▄▄        ██████   ██████
▒██▒  ██▒ ██ ▀█   █ ▒██▀ ▀█  ▓██░ ██▒▒████▄    ▓██▒ ██ ▀█   █    ▓██░  ██▒▒████▄    ▒██    ▒ ▒██    ▒
▒██░  ██▒▓██  ▀█ ██▒▒▓█    ▄ ▒██▀▀██░▒██  ▀█▄  ▒██▒▓██  ▀█ ██▒   ▓██░ ██▓▒▒██  ▀█▄  ░ ▓██▄   ░ ▓██▄
▒██   ██░▓██▒  ▐▌██▒▒▓▓▄ ▄██▒░▓█ ░██ ░██▄▄▄▄██ ░██░▓██▒  ▐▌██▒   ▒██▄█▓▒ ▒░██▄▄▄▄██   ▒   ██▒  ▒   ██▒
░ ████▓▒░▒██░   ▓██░▒ ▓███▀ ░░▓█▒░██▓ ▓█   ▓██▒░██░▒██░   ▓██░   ▒██▒ ░  ░ ▓█   ▓██▒▒██████▒▒▒██████▒▒
░ ▒░▒░▒░ ░ ▒░   ▒ ▒ ░ ░▒ ▒  ░ ▒ ░░▒░▒ ▒▒   ▓▒█░░▓  ░ ▒░   ▒ ▒    ▒▓▒░ ░  ░ ▒▒   ▓▒█░▒ ▒▓▒ ▒ ░▒ ▒▓▒ ▒ ░
  ░ ▒ ▒░ ░ ░░   ░ ▒░  ░  ▒    ▒ ░▒░ ░  ▒   ▒▒ ░ ▒ ░░ ░░   ░ ▒░   ░▒ ░       ▒   ▒▒ ░░ ░▒  ░ ░░ ░▒  ░ ░
░ ░ ░ ▒     ░   ░ ░ ░         ░  ░░ ░  ░   ▒    ▒ ░   ░   ░ ░    ░░         ░   ▒   ░  ░  ░  ░  ░  ░
    ░ ░           ░ ░ ░       ░  ░  ░      ░  ░ ░           ░                   ░  ░      ░        ░
                    ░
*/

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {ERC721} from "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {IERC4906} from "@openzeppelin/contracts/interfaces/IERC4906.sol";
import {IERC165} from "@openzeppelin/contracts/interfaces/IERC165.sol";
import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";
import {IERC5267} from "@openzeppelin/contracts/interfaces/IERC5267.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";

/// @title OnchainPass - Exclusive Beta Access NFT (ERC-721)
/// @notice Provides role-based access control, pausability, and referral-based minting.
///
/// @author Coinbase
contract OnchainPassPatched is ERC721, EIP712, Pausable, AccessControl, ReentrancyGuardTransient, IERC4906 {
    using SignatureChecker for address;

    /// @notice Admin role grants the ability to perform admin features (cannot add/revoke roles).
    bytes32 public constant ADMIN_ROLE = keccak256("ADMIN_ROLE");

    /// @notice Minter grants the ability to mint via a signed message.
    bytes32 public constant MINTER_ROLE = keccak256("MINTER_ROLE");

    /// @notice Metadata grants the ability to update NFT metadata.
    bytes32 public constant METADATA_ROLE = keccak256("METADATA_ROLE");

    /// @notice Base URI for metadata
    string public baseTokenURI;

    /// @notice Flag to restrict transfers (soulbound mode).
    bool public soulbound;

    /// @notice Prevents signature replay attacks.
    mapping(bytes32 salt => bool used) public usedSalt;

    /// @notice Tracks the next token id to be minted
    uint256 public nextTokenId;

    /// @notice Tracks how many referrals a user has remaining
    mapping(address account => uint256 balance) public referralCounts;

    /// @notice Tracks how many total referrals for a wallet.
    mapping(address account => uint256 balance) public totalReferralCounts;

    /// @notice Number of invites a user gets by default (initially set to 0).
    uint256 public globalReferralCount;

    /// @notice Type hash used for generating a referral EIP712 signed message.
    bytes32 public constant REFER_HASH = keccak256("Refer(address referralAddress,address to,uint256 referralCount,bytes32 salt,uint256 deadline)");

    /// @notice Emitted when a token is minted.
    event TokenMinted(address indexed user, uint256 tokenId);

    /// @notice Emitted when a token is minted via a referral.
    event TokenMintedViaReferral(address to, address from, bytes32 salt);

    /// @notice Emitted when soulbound status is updated.
    event SoulboundUpdated(bool status);

    /// @notice Emitted when global referral count is updated.
    event GlobalReferralCountUpdated(uint256 count);

    /// @notice Event that is emitted when referral counts change.
    event ReferralCountChanged(address indexed user, uint256 count);

    /// @notice Reverts when attempting to transfer a token while soulbound mode is enabled.
    error TransfersDisabled();

    /// @notice Reverts when a provided signature is invalid or does not match the expected signer.
    error InvalidSignature();

    /// @notice Reverts when an invalid address (zero address) is provided where a valid address is required.
    error InvalidAddress();

    /// @notice Reverts when a provided salt value has already been used, preventing replay attacks.
    error SaltAlreadyUsed();

    /// @notice Reverts when a user attempts to use a referral without having any available.
    error NoReferralsAvailable();

    /// @notice Reverts when a user attempts to mint but already holds an OnchainPass NFT.
    error AlreadyHavePass();

    /// @notice Reverts when an operation is attempted on a token ID that does not exist.
    error TokenDoesNotExist();

    /// @param baseURI The base metadata URI (e.g., IPFS).
    /// @param adminRole The contract admin.
    /// @param minterRole The minter who can initial generate minting signatures.
    /// @param metadataRole The wallet that can control metadata changes.
    constructor(string memory baseURI, address adminRole, address minterRole, address metadataRole)
        ERC721("BetaAccess", "Beta")
        EIP712("BetaAccess", "1")
    {
        baseTokenURI = baseURI;
        soulbound = true;
        nextTokenId = 1;

        if (adminRole == address(0) || minterRole == address(0) || metadataRole == address(0)) {
            revert InvalidAddress();
        }

        _grantRole(DEFAULT_ADMIN_ROLE, adminRole);
        _grantRole(ADMIN_ROLE, adminRole);
        _grantRole(MINTER_ROLE, minterRole);
        _grantRole(METADATA_ROLE, metadataRole);
    }

    // =============================================================
    //                          MINTING
    // =============================================================

    /// @notice Mints a new NFT to a recipient.
    /// @dev Only callable by an address with the MINTER_ROLE.
    /// @param to The recipient address.
    function mint(address to) external whenNotPaused onlyRole(MINTER_ROLE) {
        _mintInternal(to);
    }

    /// @notice Function to get a minting referral EIP712 signature.
    /// @param referralAddress Address who is signing the message.
    /// @param referralCount How many referrals the account will get.
    /// @param salt Unique identifier for replay protection.
    function getMessageToSign(address referralAddress, address to, uint256 referralCount, bytes32 salt, uint256 deadline)
        public
        view
        returns (bytes32)
    {
        if (saltUsed(referralAddress, salt)) revert SaltAlreadyUsed();
        if (block.timestamp > deadline) revert InvalidSignature();

        bytes32 structHash = keccak256(abi.encode(REFER_HASH, referralAddress, to, referralCount, salt, deadline));

        return _hashTypedDataV4(structHash);
    }

    /// @notice Verifies the validity of a signature.  Will fail if the salt has already been used.
    /// @param referralAddress Address who signed the message.
    /// @param referralCount Number of referral credits.
    /// @param salt Unique salt for replay protection.
    /// @param signature The signature to verify.
    function isValidSignature(address referralAddress, address to, uint256 referralCount, bytes32 salt, uint256 deadline, bytes calldata signature)
        public
        view
        returns (bool)
    {
        bytes32 messageHash = getMessageToSign(referralAddress, to, referralCount, salt, deadline);

        /// @dev Using isValidSignatureNow so we can support ERC-1271 for smart contract signatures.
        return referralAddress.isValidSignatureNow(messageHash, signature);
    }

    /// @notice Checks if a salt has been used for a given address.
    /// @param referralAddress The address.
    /// @param salt The salt to check.
    function saltUsed(address referralAddress, bytes32 salt) public view returns (bool) {
        return usedSalt[computeSalt(referralAddress, salt)];
    }

    /// @notice Generates a unique salt hash based on an address and salt.
    /// @param referralAddress The address.
    /// @param salt The salt.
    function computeSalt(address referralAddress, bytes32 salt) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(referralAddress, salt));
    }

    /**
     * @notice Helper method that allows users to mint without specifying an address.  This is helpful for use-cases
     *         where a user wants to mint to their current wallet.  This is just a pass-through to mintToWithSignature.
     */
    function mintWithSignature(address referrer, bytes32 salt, uint256 referralCount, uint256 deadline, bytes calldata signature)
        public
    {
        return mintToWithSignature(msg.sender, referrer, salt, referralCount, deadline, signature);
    }

    /**
     * @notice Mints a new NFT using a referral signature.
     * @dev This function mints an NFT to the `to` address by verifying a signature provided by a referrer.
     *      The signature must be generated off-chain using the payload returned by {getMessageToSign}. If the
     *      referrer does not hold the MINTER_ROLE, the function requires that the referrer has at least one
     *      referral available. In that case, the referral count is overwritten with the value of
     *      `globalReferralCount` (which is initially set to 0) and the referrer's available referrals are decremented.
     *      This ensures that only addresses with the MINTER_ROLE are allowed to refer users with a nonzero
     *      referral credit. Replay protection is enforced by marking the corresponding salt as used.
     *
     * @param to The address that will receive the minted NFT.
     * @param referrer The address of the referrer who provided the signature.
     * @param salt A unique identifier used for replay protection.
     * @param referralCount The number of referral credits included in the signature payload.
     * @param signature The referrer’s signature proving the referral authorization.
     */
    function mintToWithSignature(
        address to,
        address referrer,
        bytes32 salt,
        uint256 referralCount,
        uint256 deadline,
        bytes calldata signature
    ) public nonReentrant {
        if (!isValidSignature(referrer, to, referralCount, salt, deadline, signature)) {
            revert InvalidSignature();
        }

        /// @dev Check if this is our contract minter or a referral.
        if (!hasRole(MINTER_ROLE, referrer)) {
            /// @dev Set the referral count to the globalReferralCount value. When the beta is first launched,
            ///      this should be 0 so that non-minter referrers never pass on referral credits.
            referralCount = globalReferralCount;

            /// @dev remove 1 referralCount from the referrer, this should only happen when not the minter_role.
            _removeReferralsInternal(referrer, 1);
        }

        /// @dev update the referral state + set salt used so it cannot be used again.
        _addReferralsInternal(to, referralCount);
        usedSalt[computeSalt(referrer, salt)] = true;
        emit ReferralCountChanged(to, totalReferralCounts[to]);

        emit TokenMintedViaReferral(to, referrer, salt);
        _mintInternal(to);
    }

    // =============================================================
    //                        REFERRALS
    // =============================================================

    /// @notice Adds referral credits to a address.
    /// @dev Callable by an admin who has a  MINTER_ROLE
    /// @param user The recipient.
    /// @param count The number of referral credits to add.
    function addReferrals(address user, uint256 count) external onlyRole(MINTER_ROLE) {
        _addReferralsInternal(user, count);
    }

    /// @notice Returns referral counts for a given address.
    function getReferrals(address user) public view returns (uint256, uint256) {
        return (totalReferralCounts[user], referralCounts[user]);
    }

    /// @notice Removes referral credits from an address.
    /// @dev Callable by an admin who has a  MINTER_ROLE
    /// @param user The address.
    function removeReferrals(address user, uint256 count) external onlyRole(MINTER_ROLE) {
        _removeReferralsInternal(user, count);

        /// @dev avoid decrementing totalReferralCounts in _removeReferralsInternal as it is used for other purposes.
        totalReferralCounts[user] -= count;
    }

    /**
     * @notice Updates the `globalReferralCount` storage field.
     * @dev If globalReferralCount is being set to >0 all minters will receive invites.  This opens up the potential for
     *      a sybil attack as wallets can invite other wallets and there is effectively no restrictions on the number
     *      of invites going out.  Only callable by an admin who has a MINTER_ROLE.
     * @param referralCount The amount of referrals all minters will get.
     */
    function setGlobalReferrals(uint256 referralCount) external whenNotPaused onlyRole(MINTER_ROLE) {
        globalReferralCount = referralCount;
        emit GlobalReferralCountUpdated(referralCount);
    }

    // =============================================================
    //                        TRANSFER CONTROLS
    // =============================================================

    /// @notice Sets the soulbound mode.
    /// @param status `true` to restrict transfers, `false` to allow.
    function setSoulbound(bool status) external whenNotPaused onlyRole(ADMIN_ROLE) {
        soulbound = status;
        emit SoulboundUpdated(status);
    }

    /// @notice Pauses minting+referrer related functions.
    function pause() external onlyRole(ADMIN_ROLE) {
        _pause();
    }

    /// @notice Unpauses minting+referrer related functions.
    function unpause() external onlyRole(ADMIN_ROLE) {
        _unpause();
    }

    // =============================================================
    //                        METADATA
    // =============================================================

    /// @notice Updates the base URI for metadata.
    /// @param newBaseURI The new base URI.
    function setBaseURI(string memory newBaseURI) external whenNotPaused onlyRole(METADATA_ROLE) {
        baseTokenURI = newBaseURI;

        /// @dev only emit an event after the first token is minted
        if (nextTokenId > 1) {
            emit BatchMetadataUpdate(1, nextTokenId - 1);
        }
    }

    /// @notice override the tokenURI so that we don't add the tokenId to the end of the URI
    function tokenURI(uint256 tokenId) public view virtual override returns (string memory) {
        _requireOwned(tokenId);
        return _baseURI();
    }

    /// @notice Overrides supportsInterface to combine ERC721, AccessControl, and IERC4906.
    function supportsInterface(bytes4 interfaceId)
        public
        view
        virtual
        override(AccessControl, ERC721, IERC165)
        returns (bool)
    {
        return interfaceId == type(IERC4906).interfaceId || interfaceId == type(IERC5267).interfaceId
            || super.supportsInterface(interfaceId);
    }

    // =============================================================
    //                    INTERNAL + PRIVATE
    // =============================================================

    /// @notice Returns the base URI.
    function _baseURI() internal view virtual override returns (string memory) {
        return baseTokenURI;
    }

    /// @notice Overrides _update to enforce soulbound transfer restrictions.
    /// @param to who will receive the NFT.
    /// @param tokenId token to transfer.
    /// @param auth autorization scheme (see super docs).
    function _update(address to, uint256 tokenId, address auth) internal override(ERC721) returns (address) {
        address from = _ownerOf(tokenId);
        if (soulbound && from != address(0) && to != address(0)) {
            revert TransfersDisabled();
        }

        return super._update(to, tokenId, auth);
    }

    /// @notice Internal add referral function.
    /// @param user The users address.
    /// @param count The number of referrals to add.
    function _addReferralsInternal(address user, uint256 count) internal whenNotPaused {
        totalReferralCounts[user] += count;
        referralCounts[user] += count;
        emit ReferralCountChanged(user, referralCounts[user]);
    }

    /// @notice Internal remove referral function.
    /// @param user The users address.
    /// @param count The number of referrals to remove.
    function _removeReferralsInternal(address user, uint256 count) internal whenNotPaused {
        /// @dev For referral mints by non-minters, ensure the referrer has enough referral credits.
        if (referralCounts[user] < count) revert NoReferralsAvailable();

        referralCounts[user] -= count;
        emit ReferralCountChanged(user, referralCounts[user]);
    }

    /// @notice Internal mint function.
    /// @param to The recipient address.
    function _mintInternal(address to) internal whenNotPaused {
        if (balanceOf(to) > 0) revert AlreadyHavePass();
        uint256 tokenId = nextTokenId;
        unchecked {
            ++nextTokenId;
        }
        _safeMint(to, tokenId);
        emit TokenMinted(to, tokenId);
    }
}
