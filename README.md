# ChipSeal

Batch-level tokenization for semiconductor chips. ChipSeal anchors production batches and individual chip identities on the Stacks blockchain, providing an immutable, auditable defense against counterfeit components in global semiconductor supply chains.

---

## Overview

Semiconductor counterfeiting costs the industry billions annually and introduces critical risks into defense, medical, and consumer electronics. ChipSeal solves this by giving each chip an on-chain identity — cryptographically bound to its physical characteristics — that any party in the supply chain can verify without trusting a centralized database.

Key design principles:

- Manufacturers commit a Merkle root over all chip serial hashes at batch creation time, making post-hoc insertion of fake chips detectable.
- Each chip token stores hashes of three independent physical identifiers: serial number, silicon fingerprint, and factory test signature.
- A full custody chain is recorded on-chain from initial minting through every transfer to end-of-life retirement.
- Independent auditors can submit authenticity reports; a negative verdict automatically flags the chip.

---

## Features

- **Manufacturer registry** — Contract owner approves and manages chip manufacturers by principal address.
- **Auditor registry** — Contract owner approves independent third-party auditors.
- **Batch management** — Manufacturers open production batches with a Merkle root commitment, then seal them once all chips are minted. Batches can be recalled with a reason.
- **Chip minting** — Each chip is tokenized with a SHA-256 serial hash, silicon ID hash, and test signature hash. Duplicate registration is prevented via an on-chain serial hash index.
- **Custody transfers** — The current custodian transfers a chip to any principal. Every transfer is appended to an immutable sequential custody log.
- **Chip status lifecycle** — Chips move through Active, Flagged, Recalled, and Retired states with enforced role-based transitions.
- **Audit reports** — Active auditors submit verdicts with an evidence hash. A false verdict auto-flags active chips.
- **Authenticity verification** — A single read-only call verifies chip status, batch membership, silicon fingerprint match, and batch seal status.
- **Protocol statistics** — Global counters for total batches, chips, flagged chips, and recalled chips.

---

## Contract Architecture

### Roles

| Role | Assignment | Capabilities |
|---|---|---|
| Contract Owner | Deployer (`tx-sender` at deploy time) | Register/deactivate manufacturers and auditors |
| Manufacturer | Registered by owner | Create/seal/recall batches, mint chips, recall/clear-flag individual chips |
| Auditor | Registered by owner | Flag chips, submit audit reports |
| Custodian | Any principal holding a chip | Transfer custody, retire chip |

### Status Codes

**Batch status**

| Constant | Value | Meaning |
|---|---|---|
| `BATCH-STATUS-OPEN` | 1 | Accepting chip mints |
| `BATCH-STATUS-SEALED` | 2 | No further mints allowed |
| `BATCH-STATUS-RECALLED` | 3 | Entire batch recalled |

**Chip status**

| Constant | Value | Meaning |
|---|---|---|
| `CHIP-STATUS-ACTIVE` | 1 | Authentic and transferable |
| `CHIP-STATUS-FLAGGED` | 2 | Suspect, transfers blocked |
| `CHIP-STATUS-RECALLED` | 3 | Manufacturer recall |
| `CHIP-STATUS-RETIRED` | 4 | End of life |

---

## Contract Functions

### Owner — Manufacturer Management

#### `register-manufacturer`

```
(register-manufacturer (address principal) (name (string-ascii 128)) (country (string-ascii 64)))
```

Registers a new approved chip manufacturer. Only callable by the contract owner. Fails if the address is already registered.

#### `deactivate-manufacturer`

```
(deactivate-manufacturer (address principal))
```

Deactivates an existing manufacturer, preventing them from creating batches or minting chips. Only callable by the contract owner.

---

### Owner — Auditor Management

#### `register-auditor`

```
(register-auditor (address principal) (name (string-ascii 128)))
```

Registers a new approved third-party auditor. Only callable by the contract owner.

#### `deactivate-auditor`

```
(deactivate-auditor (address principal))
```

Deactivates an existing auditor, preventing them from submitting reports or flagging chips.

---

### Manufacturer — Batch Operations

#### `create-batch`

```
(create-batch
  (batch-code      (string-ascii 64))
  (part-number     (string-ascii 64))
  (fab-node-nm     uint)
  (wafer-lot       (string-ascii 64))
  (production-date uint)
  (quantity        uint)
  (merkle-root     (buff 32)))
```

Opens a new production batch. `merkle-root` is a 32-byte hash commitment over all chip serial hashes in the batch, enabling off-chain proof of inclusion. `quantity` must be between 1 and 10,000. Returns the new `batch-id`.

| Parameter | Description |
|---|---|
| `batch-code` | Manufacturer-internal batch identifier, unique per manufacturer |
| `part-number` | Component part number |
| `fab-node-nm` | Fabrication node in nanometers (e.g., 5, 7, 14) |
| `wafer-lot` | Wafer lot reference |
| `production-date` | Unix timestamp of production |
| `quantity` | Declared chip count for this batch |
| `merkle-root` | 32-byte Merkle root over chip serial hashes |

#### `seal-batch`

```
(seal-batch (batch-id uint))
```

Seals a batch, preventing any further chip minting. Only callable by the manufacturer who created the batch. A sealed batch is a prerequisite for `verify-chip-authenticity` to return true.

#### `recall-batch`

```
(recall-batch (batch-id uint) (reason (string-ascii 256)))
```

Marks an entire batch as recalled with a human-readable reason. Only callable by the creating manufacturer.

---

### Manufacturer — Chip Minting

#### `mint-chip`

```
(mint-chip
  (batch-id          uint)
  (serial-hash       (buff 32))
  (silicon-id-hash   (buff 32))
  (test-signature    (buff 32))
  (initial-custodian principal))
```

Mints a chip token into an open batch. All three hash fields must be 32 bytes (SHA-256). `serial-hash` must be globally unique — duplicate registration is rejected. Returns the new `chip-id` and records the initial custody entry.

| Parameter | Description |
|---|---|
| `serial-hash` | SHA-256 of the physical serial number |
| `silicon-id-hash` | SHA-256 of the on-die silicon fingerprint (PUF or equivalent) |
| `test-signature` | SHA-256 of the factory test vector signature |
| `initial-custodian` | Principal receiving first custody |

---

### Custody Transfer

#### `transfer-custody`

```
(transfer-custody (chip-id uint) (to principal) (memo (string-ascii 128)))
```

Transfers custody of a chip to a new principal. Only callable by the current custodian. The chip must be in Active status — flagged chips cannot be transferred. Appends a new entry to the custody log. Returns the new custody sequence number.

---

### Chip Status Management

#### `flag-chip`

```
(flag-chip (chip-id uint) (reason (string-ascii 256)))
```

Flags an active chip as suspect, blocking transfers. Callable by any active manufacturer or auditor. Increments the global flagged counter.

#### `clear-flag`

```
(clear-flag (chip-id uint))
```

Clears a flag on a chip, returning it to Active status. Only callable by the original manufacturing principal. Decrements the global flagged counter.

#### `recall-chip`

```
(recall-chip (chip-id uint) (reason (string-ascii 256)))
```

Recalls an individual chip regardless of batch status. Only callable by the original manufacturing principal.

#### `retire-chip`

```
(retire-chip (chip-id uint))
```

Marks a chip as retired (end of life). Only callable by the current custodian. The chip must be in Active status.

---

### Auditor — Authenticity Reports

#### `submit-audit-report`

```
(submit-audit-report
  (chip-id       uint)
  (verdict       bool)
  (evidence-hash (buff 32))
  (notes         (string-ascii 256)))
```

Submits an authenticity audit report for a chip. `verdict = true` means authentic; `verdict = false` means suspect. A false verdict automatically flags the chip if it is currently active. `evidence-hash` must be a 32-byte hash of off-chain evidence. Returns the `report-id`.

---

### Read-Only Functions

#### `get-batch`

```
(get-batch (batch-id uint))
```

Returns the full batch record for a given batch ID, or `none`.

#### `get-chip`

```
(get-chip (chip-id uint))
```

Returns the full chip record for a given chip ID, or `none`.

#### `get-chip-by-serial-hash`

```
(get-chip-by-serial-hash (serial-hash (buff 32)))
```

Looks up a chip record directly by its 32-byte serial hash. Returns the chip record or `none`.

#### `get-chip-id-by-serial-hash`

```
(get-chip-id-by-serial-hash (serial-hash (buff 32)))
```

Returns the `chip-id` mapped to a serial hash, or `none`.

#### `get-custody-entry`

```
(get-custody-entry (chip-id uint) (seq uint))
```

Returns a single custody log entry for a chip by sequence number, or `none`.

#### `get-audit-report`

```
(get-audit-report (chip-id uint) (report-id uint))
```

Returns a specific audit report for a chip by report ID, or `none`.

#### `get-audit-report-count`

```
(get-audit-report-count (chip-id uint))
```

Returns the total number of audit reports filed against a chip.

#### `get-manufacturer`

```
(get-manufacturer (address principal))
```

Returns the manufacturer record for a principal, or `none`.

#### `get-auditor`

```
(get-auditor (address principal))
```

Returns the auditor record for a principal, or `none`.

#### `is-active-manufacturer`

```
(is-active-manufacturer (address principal))
```

Returns `true` if the principal is a registered, active manufacturer.

#### `is-active-auditor`

```
(is-active-auditor (address principal))
```

Returns `true` if the principal is a registered, active auditor.

#### `get-batch-id-by-code`

```
(get-batch-id-by-code (manufacturer principal) (batch-code (string-ascii 64)))
```

Returns the `batch-id` for a given manufacturer and batch code combination, or `none`.

#### `get-stats`

```
(get-stats)
```

Returns global protocol counters:

```clarity
{
  total-batches:  uint,
  total-chips:    uint,
  total-flagged:  uint,
  total-recalled: uint
}
```

#### `verify-chip-authenticity`

```
(verify-chip-authenticity
  (chip-id         uint)
  (expected-batch  uint)
  (silicon-id-hash (buff 32)))
```

Returns `true` only when all four conditions hold:

1. Chip status is Active.
2. Chip belongs to `expected-batch`.
3. The provided `silicon-id-hash` matches the on-chain record.
4. The batch is in Sealed status.

This is the primary anti-counterfeiting verification entrypoint.

---

## Error Codes

| Code | Constant | Description |
|---|---|---|
| u100 | `ERR-NOT-AUTHORIZED` | Caller lacks permission for this action |
| u101 | `ERR-BATCH-NOT-FOUND` | Batch ID does not exist |
| u102 | `ERR-CHIP-NOT-FOUND` | Chip ID does not exist |
| u103 | `ERR-BATCH-ALREADY-EXISTS` | Batch code already used by this manufacturer |
| u104 | `ERR-CHIP-ALREADY-EXISTS` | Serial hash already registered |
| u105 | `ERR-BATCH-SEALED` | Batch is already sealed |
| u106 | `ERR-BATCH-NOT-SEALED` | Batch must be sealed for this operation |
| u107 | `ERR-INVALID-STATUS` | Chip or batch is not in the required status |
| u108 | `ERR-NOT-MANUFACTURER` | Caller is not a registered active manufacturer |
| u109 | `ERR-NOT-AUDITOR` | Caller is not a registered active auditor |
| u110 | `ERR-CHIP-FLAGGED` | Chip is flagged and cannot be transferred |
| u111 | `ERR-INVALID-QUANTITY` | Quantity is zero, exceeds maximum, or batch is full |
| u112 | `ERR-ALREADY-REGISTERED` | Address is already in the registry |
| u113 | `ERR-CUSTODY-TRANSFER-FAIL` | Custody transfer failed |
| u114 | `ERR-INVALID-HASH` | Hash buffer is not exactly 32 bytes |

---

## Installation

### Prerequisites

- [Clarinet](https://github.com/hirosystems/clarinet) v2.x or later
- Node.js 18+ (for Clarinet's test runner)

### Setup

```bash
# Install Clarinet via Homebrew (macOS/Linux)
brew install clarinet

# Or install via cargo
cargo install clarinet-cli

# Clone the repository
git clone https://github.com/your-org/chipseal
cd chipseal

# Verify the project structure
clarinet check
```

### Project Structure

```
chipseal/
  Clarinet.toml
  contracts/
    chipseal.clar
  tests/
    chipseal.test.ts
  settings/
    Devnet.toml
    Testnet.toml
    Mainnet.toml
```

### Running Tests

```bash
clarinet test
```

### Starting a Local Devnet

```bash
clarinet integrate
```

---

## Deployment

### Testnet

1. Configure your deployer account in `settings/Testnet.toml` with a funded STX address.

2. Deploy using Clarinet:

```bash
clarinet deployments apply --devnet   # local devnet
clarinet deployments apply --testnet  # Stacks testnet
```

3. Alternatively, deploy directly with the Stacks CLI:

```bash
stx deploy_contract chipseal contracts/chipseal.clar \
  --network testnet \
  --fee 2000 \
  --nonce <your-nonce>
```

### Mainnet

1. Audit the contract thoroughly. Verify all hash commitments and role restrictions match your operational security model.

2. Fund your deployer address with sufficient STX to cover the contract deployment fee.

3. Deploy:

```bash
clarinet deployments apply --mainnet
```

4. After deployment, record the contract address and call `register-manufacturer` for each approved manufacturing partner before any production batches are created.

---

## Operational Workflow

```
Owner deploys contract
        |
        v
Owner calls register-manufacturer for each approved fab
Owner calls register-auditor for each approved auditor
        |
        v
Manufacturer calls create-batch (commits Merkle root)
        |
        v
Manufacturer calls mint-chip for each unit in the batch
        |
        v
Manufacturer calls seal-batch (no further mints allowed)
        |
        v
Chips enter supply chain via transfer-custody
        |
        +---> Auditor inspects a unit
        |         calls submit-audit-report
        |         false verdict auto-flags chip
        |
        +---> Manufacturer discovers counterfeit batch
        |         calls recall-batch or recall-chip
        |
        +---> End customer verifies unit
                  calls verify-chip-authenticity
```

---

## Security Considerations

- The `CONTRACT-OWNER` constant is set at deploy time to `tx-sender` and cannot be changed. Deploy from a secured multisig or hardware-wallet-controlled address.
- All three chip hash fields (`serial-hash`, `silicon-id-hash`, `test-signature`) must be computed off-chain from physical measurements and kept confidential until minting. On-chain storage of raw identifiers would enable cloning attacks.
- The Merkle root committed at batch creation enables any verifier to prove that a chip serial hash was or was not part of the original batch, without trusting the manufacturer's off-chain records.
- Manufacturers should seal batches promptly after minting is complete. An unsealed batch allows the manufacturer to mint additional chips after distribution, weakening authenticity guarantees.
- The 32-byte buffer requirement on all hash inputs enforces SHA-256 output length. Callers must not truncate or pad hashes.

---

## License

MIT