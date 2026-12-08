# OnchainPass referral signature does not bind the recipient — fork PoC

Target: `OnchainPass` (BetaAccess) on Base, `0xe3EB165C9ED6D6D87A59C410C8F30bABac44FeFD`
(Sourcify exact_match, solc 0.8.26). Cantina Coinbase bounty, Tier 1 asset "Onchain Pass".

## The defect

`mintToWithSignature(to, referrer, salt, referralCount, signature)` verifies an EIP-712
signature over `Refer(address referralAddress,uint256 referralCount,bytes32 salt)`.
The signed struct binds the referrer, the credit count, and a single-use salt — but not
the recipient `to`, and it carries no deadline. Anyone who sees a valid referral
signature can spend it first to their own address:

- the pass (soulbound, 1 per address) lands with the attacker,
- the salt is consumed, so the intended recipient's mint reverts `SaltAlreadyUsed`,
- for a non-minter referrer, one of the referrer's referral credits is burned by the
  attacker's spend,
- for a MINTER_ROLE signature with `referralCount > 0`, the attacker also receives the
  credits and can mint further passes to sybil addresses.

Production context (census 8 Dec 2026): all 188,120 passes were minted through this
signature path; every sampled mint (4,386) carries referrer
`0xf9d172ea24a6cef13bc90378a9b47e0f2b21f8ff` (the sole MINTER_ROLE holder, an EOA with
nonce 0) and `referralCount = 0`, submitted as ERC-4337 userOps through EntryPoint v0.6.
The signature is therefore observable pre-inclusion in the userOp mempool, and any
unredeemed signature never expires.

## Tests

Forks Base at block 67489261 (Tenderly public gateway) and runs 8 cells against the
live deployment. Test-only state changes use `vm.prank` against live role holders.

1. `test_Control_VictimMintsOwnInvite` — intended recipient mints; referrer credit 3 -> 2.
2. `test_FrontRun_AttackerStealsPassAndBurnsReferrerCredit` — attacker spends the
   victim's invite; victim's mint reverts `SaltAlreadyUsed`.
3. `test_FrontRun_MinterSignatureStealsCredits` — MINTER signature with count 5:
   attacker takes pass + 5 credits, mints 5 sybil passes (1 invite -> 6 passes).
4. `test_NoDeadline_SignatureValidAfter365Days` — signature still valid after a year.
5. `test_PassHolderFrontRun_RevertsAndSaltSurvives` — bound: a pass-holder's front-run
   reverts `AlreadyHavePass` and the salt survives.
6. `test_NullifierPresent_TheftStillSucceeds` — the salt nullifier works and the theft
   still succeeds; a replay nullifier does not cure a missing recipient binding.
7. `test_PatchedBinding_KillsFrontRun` — with `to` + `deadline` bound into the struct
   (`src/OnchainPassPatched.sol`), the front-run reverts and the victim mints.
8. `test_PatchedBinding_ExpiredDeadlineReverts` — expired invites revert under the fix.

Run: `forge test -vv`

## Fix

Bind the recipient and an expiry into the signed struct:
`Refer(address referralAddress,address to,uint256 referralCount,bytes32 salt,uint256 deadline)`,
and reject expired signatures in `getMessageToSign`. `src/OnchainPassPatched.sol` is the
minimal patched copy used by cells 7-8.

Fork-only research. No mainnet transactions were sent.
