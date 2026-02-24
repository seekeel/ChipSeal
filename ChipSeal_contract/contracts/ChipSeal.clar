;; ChipSeal - Batch-level tokenization for semiconductor chips
;; On-chain authenticity anchors defending against global supply chain counterfeiting threats.

;; ============================================================
;; CONSTANTS
;; ============================================================

(define-constant CONTRACT-OWNER tx-sender)

;; Error codes
(define-constant ERR-NOT-AUTHORIZED        (err u100))
(define-constant ERR-BATCH-NOT-FOUND       (err u101))
(define-constant ERR-CHIP-NOT-FOUND        (err u102))
(define-constant ERR-BATCH-ALREADY-EXISTS  (err u103))
(define-constant ERR-CHIP-ALREADY-EXISTS   (err u104))
(define-constant ERR-BATCH-SEALED          (err u105))
(define-constant ERR-BATCH-NOT-SEALED      (err u106))
(define-constant ERR-INVALID-STATUS        (err u107))
(define-constant ERR-NOT-MANUFACTURER      (err u108))
(define-constant ERR-NOT-AUDITOR           (err u109))
(define-constant ERR-CHIP-FLAGGED          (err u110))
(define-constant ERR-INVALID-QUANTITY      (err u111))
(define-constant ERR-ALREADY-REGISTERED    (err u112))
(define-constant ERR-CUSTODY-TRANSFER-FAIL (err u113))
(define-constant ERR-INVALID-HASH          (err u114))

;; Chip status codes
(define-constant CHIP-STATUS-ACTIVE    u1)
(define-constant CHIP-STATUS-FLAGGED   u2)
(define-constant CHIP-STATUS-RECALLED  u3)
(define-constant CHIP-STATUS-RETIRED   u4)

;; Batch status codes
(define-constant BATCH-STATUS-OPEN     u1)
(define-constant BATCH-STATUS-SEALED   u2)
(define-constant BATCH-STATUS-RECALLED u3)

;; Maximum chips per batch
(define-constant MAX-CHIPS-PER-BATCH u10000)

;; ============================================================
;; DATA VARS
;; ============================================================

(define-data-var total-batches     uint u0)
(define-data-var total-chips       uint u0)
(define-data-var total-flagged     uint u0)
(define-data-var total-recalled    uint u0)

;; ============================================================
;; DATA MAPS
;; ============================================================

;; Manufacturer registry - approved chip manufacturers
(define-map manufacturers
  { address: principal }
  {
    name:          (string-ascii 128),
    country:       (string-ascii 64),
    registered-at: uint,
    active:        bool
  }
)

;; Auditor registry - approved third-party auditors
(define-map auditors
  { address: principal }
  {
    name:          (string-ascii 128),
    registered-at: uint,
    active:        bool
  }
)

;; Batch records - a production batch of chips from a manufacturer
(define-map batches
  { batch-id: uint }
  {
    manufacturer:     principal,
    batch-code:       (string-ascii 64),
    part-number:      (string-ascii 64),
    fab-node-nm:      uint,                ;; fabrication node in nanometers e.g. 5 7 14
    wafer-lot:        (string-ascii 64),
    production-date:  uint,               ;; unix timestamp
    quantity:         uint,
    registered-chips: uint,
    status:           uint,               ;; BATCH-STATUS-*
    merkle-root:      (buff 32),          ;; hash commitment over all chip serial hashes
    created-at-block: uint,
    sealed-at-block:  uint,
    recall-reason:    (string-ascii 256)
  }
)

;; Chip records - individual chip tokenization
(define-map chips
  { chip-id: uint }
  {
    batch-id:          uint,
    serial-hash:       (buff 32),          ;; sha256 of physical serial number
    silicon-id-hash:   (buff 32),          ;; sha256 of on-die silicon fingerprint
    test-signature:    (buff 32),          ;; hash of factory test vector signature
    current-custodian: principal,
    original-mfg:      principal,
    status:            uint,               ;; CHIP-STATUS-*
    flag-reason:       (string-ascii 256),
    custody-count:     uint,
    minted-at-block:   uint,
    last-updated:      uint
  }
)

;; Index: serial-hash -> chip-id  (prevents duplicate registration)
(define-map serial-hash-index
  { serial-hash: (buff 32) }
  { chip-id: uint }
)

;; Index: batch-code -> batch-id per manufacturer (prevents duplicate batch codes)
(define-map batch-code-index
  { manufacturer: principal, batch-code: (string-ascii 64) }
  { batch-id: uint }
)

;; Custody chain log per chip
(define-map custody-log
  { chip-id: uint, seq: uint }
  {
    from:           principal,
    to:             principal,
    transferred-at: uint,               ;; block height
    memo:           (string-ascii 128)
  }
)

;; Audit reports submitted by approved auditors
(define-map audit-reports
  { chip-id: uint, report-id: uint }
  {
    auditor:       principal,
    verdict:       bool,                 ;; true = authentic, false = suspect
    evidence-hash: (buff 32),
    notes:         (string-ascii 256),
    submitted-at:  uint
  }
)

;; Count of audit reports per chip
(define-map audit-report-count
  { chip-id: uint }
  { count: uint }
)

;; ============================================================
;; PRIVATE HELPERS
;; ============================================================

(define-private (is-contract-owner)
  (is-eq tx-sender CONTRACT-OWNER)
)

(define-private (is-manufacturer (addr principal))
  (match (map-get? manufacturers { address: addr })
    mfg (get active mfg)
    false
  )
)

(define-private (is-auditor (addr principal))
  (match (map-get? auditors { address: addr })
    aud (get active aud)
    false
  )
)

(define-private (batch-exists (batch-id uint))
  (is-some (map-get? batches { batch-id: batch-id }))
)

(define-private (chip-exists (chip-id uint))
  (is-some (map-get? chips { chip-id: chip-id }))
)

(define-private (batch-is-open (batch-id uint))
  (match (map-get? batches { batch-id: batch-id })
    batch (is-eq (get status batch) BATCH-STATUS-OPEN)
    false
  )
)

(define-private (get-next-batch-id)
  (let ((current (var-get total-batches)))
    (var-set total-batches (+ current u1))
    (+ current u1)
  )
)

(define-private (get-next-chip-id)
  (let ((current (var-get total-chips)))
    (var-set total-chips (+ current u1))
    (+ current u1)
  )
)

(define-private (get-next-report-id (chip-id uint))
  (let ((current (default-to u0
          (get count (map-get? audit-report-count { chip-id: chip-id })))))
    (map-set audit-report-count { chip-id: chip-id } { count: (+ current u1) })
    (+ current u1)
  )
)

;; ============================================================
;; OWNER - MANUFACTURER MANAGEMENT
;; ============================================================

;; Register a new chip manufacturer (contract owner only)
(define-public (register-manufacturer
    (address principal)
    (name    (string-ascii 128))
    (country (string-ascii 64)))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
    (asserts! (is-none (map-get? manufacturers { address: address })) ERR-ALREADY-REGISTERED)
    (map-set manufacturers
      { address: address }
      {
        name:          name,
        country:       country,
        registered-at: stacks-block-height,
        active:        true
      }
    )
    (ok true)
  )
)

;; Deactivate a manufacturer (contract owner only)
(define-public (deactivate-manufacturer (address principal))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
    (match (map-get? manufacturers { address: address })
      mfg (begin
        (map-set manufacturers
          { address: address }
          (merge mfg { active: false })
        )
        (ok true)
      )
      ERR-NOT-AUTHORIZED
    )
  )
)

;; ============================================================
;; OWNER - AUDITOR MANAGEMENT
;; ============================================================

;; Register a third-party auditor (contract owner only)
(define-public (register-auditor
    (address principal)
    (name    (string-ascii 128)))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
    (asserts! (is-none (map-get? auditors { address: address })) ERR-ALREADY-REGISTERED)
    (map-set auditors
      { address: address }
      {
        name:          name,
        registered-at: stacks-block-height,
        active:        true
      }
    )
    (ok true)
  )
)

;; Deactivate an auditor (contract owner only)
(define-public (deactivate-auditor (address principal))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
    (match (map-get? auditors { address: address })
      aud (begin
        (map-set auditors
          { address: address }
          (merge aud { active: false })
        )
        (ok true)
      )
      ERR-NOT-AUTHORIZED
    )
  )
)

;; ============================================================
;; MANUFACTURER - BATCH OPERATIONS
;; ============================================================

;; Open a new production batch and commit its merkle-root
(define-public (create-batch
    (batch-code      (string-ascii 64))
    (part-number     (string-ascii 64))
    (fab-node-nm     uint)
    (wafer-lot       (string-ascii 64))
    (production-date uint)
    (quantity        uint)
    (merkle-root     (buff 32)))
  (let ((batch-id (get-next-batch-id)))
    (asserts! (is-manufacturer tx-sender) ERR-NOT-MANUFACTURER)
    (asserts! (is-none (map-get? batch-code-index
                { manufacturer: tx-sender, batch-code: batch-code }))
              ERR-BATCH-ALREADY-EXISTS)
    (asserts! (and (> quantity u0) (<= quantity MAX-CHIPS-PER-BATCH)) ERR-INVALID-QUANTITY)
    (asserts! (is-eq (len merkle-root) u32) ERR-INVALID-HASH)
    (map-set batches
      { batch-id: batch-id }
      {
        manufacturer:     tx-sender,
        batch-code:       batch-code,
        part-number:      part-number,
        fab-node-nm:      fab-node-nm,
        wafer-lot:        wafer-lot,
        production-date:  production-date,
        quantity:         quantity,
        registered-chips: u0,
        status:           BATCH-STATUS-OPEN,
        merkle-root:      merkle-root,
        created-at-block: stacks-block-height,
        sealed-at-block:  u0,
        recall-reason:    ""
      }
    )
    (map-set batch-code-index
      { manufacturer: tx-sender, batch-code: batch-code }
      { batch-id: batch-id }
    )
    (ok batch-id)
  )
)

;; Seal a batch - prevents further chip minting
(define-public (seal-batch (batch-id uint))
  (begin
    (asserts! (is-manufacturer tx-sender) ERR-NOT-MANUFACTURER)
    (asserts! (batch-exists batch-id) ERR-BATCH-NOT-FOUND)
    (match (map-get? batches { batch-id: batch-id })
      batch (begin
        (asserts! (is-eq (get manufacturer batch) tx-sender) ERR-NOT-AUTHORIZED)
        (asserts! (is-eq (get status batch) BATCH-STATUS-OPEN) ERR-BATCH-SEALED)
        (map-set batches
          { batch-id: batch-id }
          (merge batch {
            status:          BATCH-STATUS-SEALED,
            sealed-at-block: stacks-block-height
          })
        )
        (ok true)
      )
      ERR-BATCH-NOT-FOUND
    )
  )
)

;; Issue a recall on an entire batch
(define-public (recall-batch (batch-id uint) (reason (string-ascii 256)))
  (begin
    (asserts! (is-manufacturer tx-sender) ERR-NOT-MANUFACTURER)
    (asserts! (batch-exists batch-id) ERR-BATCH-NOT-FOUND)
    (match (map-get? batches { batch-id: batch-id })
      batch (begin
        (asserts! (is-eq (get manufacturer batch) tx-sender) ERR-NOT-AUTHORIZED)
        (asserts! (not (is-eq (get status batch) BATCH-STATUS-RECALLED)) ERR-INVALID-STATUS)
        (map-set batches
          { batch-id: batch-id }
          (merge batch {
            status:        BATCH-STATUS-RECALLED,
            recall-reason: reason
          })
        )
        (var-set total-recalled (+ (var-get total-recalled) u1))
        (ok true)
      )
      ERR-BATCH-NOT-FOUND
    )
  )
)

;; ============================================================
;; MANUFACTURER - CHIP MINTING
;; ============================================================

;; Mint a chip token into an open batch
(define-public (mint-chip
    (batch-id          uint)
    (serial-hash       (buff 32))
    (silicon-id-hash   (buff 32))
    (test-signature    (buff 32))
    (initial-custodian principal))
  (let ((chip-id (get-next-chip-id)))
    (asserts! (is-manufacturer tx-sender) ERR-NOT-MANUFACTURER)
    (asserts! (batch-exists batch-id) ERR-BATCH-NOT-FOUND)
    (asserts! (batch-is-open batch-id) ERR-BATCH-SEALED)
    (asserts! (is-none (map-get? serial-hash-index { serial-hash: serial-hash }))
              ERR-CHIP-ALREADY-EXISTS)
    (asserts! (is-eq (len serial-hash)     u32) ERR-INVALID-HASH)
    (asserts! (is-eq (len silicon-id-hash) u32) ERR-INVALID-HASH)
    (asserts! (is-eq (len test-signature)  u32) ERR-INVALID-HASH)
    (match (map-get? batches { batch-id: batch-id })
      batch (begin
        (asserts! (is-eq (get manufacturer batch) tx-sender) ERR-NOT-AUTHORIZED)
        (asserts! (< (get registered-chips batch) (get quantity batch)) ERR-INVALID-QUANTITY)
        ;; Write chip record
        (map-set chips
          { chip-id: chip-id }
          {
            batch-id:          batch-id,
            serial-hash:       serial-hash,
            silicon-id-hash:   silicon-id-hash,
            test-signature:    test-signature,
            current-custodian: initial-custodian,
            original-mfg:      tx-sender,
            status:            CHIP-STATUS-ACTIVE,
            flag-reason:       "",
            custody-count:     u1,
            minted-at-block:   stacks-block-height,
            last-updated:      stacks-block-height
          }
        )
        ;; Index serial hash for fast lookup
        (map-set serial-hash-index
          { serial-hash: serial-hash }
          { chip-id: chip-id }
        )
        ;; Record initial custody entry
        (map-set custody-log
          { chip-id: chip-id, seq: u1 }
          {
            from:           tx-sender,
            to:             initial-custodian,
            transferred-at: stacks-block-height,
            memo:           "initial-custody"
          }
        )
        ;; Increment batch registered-chips counter
        (map-set batches
          { batch-id: batch-id }
          (merge batch { registered-chips: (+ (get registered-chips batch) u1) })
        )
        (ok chip-id)
      )
      ERR-BATCH-NOT-FOUND
    )
  )
)

;; ============================================================
;; CUSTODY TRANSFER
;; ============================================================

;; Transfer custody of a chip to a new party (current custodian only)
(define-public (transfer-custody
    (chip-id uint)
    (to      principal)
    (memo    (string-ascii 128)))
  (begin
    (asserts! (chip-exists chip-id) ERR-CHIP-NOT-FOUND)
    (match (map-get? chips { chip-id: chip-id })
      chip (begin
        (asserts! (is-eq (get current-custodian chip) tx-sender) ERR-NOT-AUTHORIZED)
        (asserts! (is-eq (get status chip) CHIP-STATUS-ACTIVE) ERR-CHIP-FLAGGED)
        (let ((new-seq (+ (get custody-count chip) u1)))
          (map-set custody-log
            { chip-id: chip-id, seq: new-seq }
            {
              from:           tx-sender,
              to:             to,
              transferred-at: stacks-block-height,
              memo:           memo
            }
          )
          (map-set chips
            { chip-id: chip-id }
            (merge chip {
              current-custodian: to,
              custody-count:     new-seq,
              last-updated:      stacks-block-height
            })
          )
          (ok new-seq)
        )
      )
      ERR-CHIP-NOT-FOUND
    )
  )
)

;; ============================================================
;; CHIP STATUS MANAGEMENT
;; ============================================================

;; Flag a chip as suspect (any active manufacturer or auditor)
(define-public (flag-chip (chip-id uint) (reason (string-ascii 256)))
  (begin
    (asserts! (chip-exists chip-id) ERR-CHIP-NOT-FOUND)
    (asserts! (or (is-manufacturer tx-sender) (is-auditor tx-sender)) ERR-NOT-AUTHORIZED)
    (match (map-get? chips { chip-id: chip-id })
      chip (begin
        (asserts! (is-eq (get status chip) CHIP-STATUS-ACTIVE) ERR-INVALID-STATUS)
        (map-set chips
          { chip-id: chip-id }
          (merge chip {
            status:       CHIP-STATUS-FLAGGED,
            flag-reason:  reason,
            last-updated: stacks-block-height
          })
        )
        (var-set total-flagged (+ (var-get total-flagged) u1))
        (ok true)
      )
      ERR-CHIP-NOT-FOUND
    )
  )
)

;; Clear a flag on a chip (original manufacturer only)
(define-public (clear-flag (chip-id uint))
  (begin
    (asserts! (chip-exists chip-id) ERR-CHIP-NOT-FOUND)
    (asserts! (is-manufacturer tx-sender) ERR-NOT-MANUFACTURER)
    (match (map-get? chips { chip-id: chip-id })
      chip (begin
        (asserts! (is-eq (get original-mfg chip) tx-sender) ERR-NOT-AUTHORIZED)
        (asserts! (is-eq (get status chip) CHIP-STATUS-FLAGGED) ERR-INVALID-STATUS)
        (map-set chips
          { chip-id: chip-id }
          (merge chip {
            status:       CHIP-STATUS-ACTIVE,
            flag-reason:  "",
            last-updated: stacks-block-height
          })
        )
        (var-set total-flagged (- (var-get total-flagged) u1))
        (ok true)
      )
      ERR-CHIP-NOT-FOUND
    )
  )
)

;; Recall a specific chip (original manufacturer only)
(define-public (recall-chip (chip-id uint) (reason (string-ascii 256)))
  (begin
    (asserts! (chip-exists chip-id) ERR-CHIP-NOT-FOUND)
    (asserts! (is-manufacturer tx-sender) ERR-NOT-MANUFACTURER)
    (match (map-get? chips { chip-id: chip-id })
      chip (begin
        (asserts! (is-eq (get original-mfg chip) tx-sender) ERR-NOT-AUTHORIZED)
        (asserts! (not (is-eq (get status chip) CHIP-STATUS-RECALLED)) ERR-INVALID-STATUS)
        (map-set chips
          { chip-id: chip-id }
          (merge chip {
            status:       CHIP-STATUS-RECALLED,
            flag-reason:  reason,
            last-updated: stacks-block-height
          })
        )
        (var-set total-recalled (+ (var-get total-recalled) u1))
        (ok true)
      )
      ERR-CHIP-NOT-FOUND
    )
  )
)

;; Retire a chip - mark end of life (current custodian only)
(define-public (retire-chip (chip-id uint))
  (begin
    (asserts! (chip-exists chip-id) ERR-CHIP-NOT-FOUND)
    (match (map-get? chips { chip-id: chip-id })
      chip (begin
        (asserts! (is-eq (get current-custodian chip) tx-sender) ERR-NOT-AUTHORIZED)
        (asserts! (is-eq (get status chip) CHIP-STATUS-ACTIVE) ERR-INVALID-STATUS)
        (map-set chips
          { chip-id: chip-id }
          (merge chip {
            status:       CHIP-STATUS-RETIRED,
            last-updated: stacks-block-height
          })
        )
        (ok true)
      )
      ERR-CHIP-NOT-FOUND
    )
  )
)

;; ============================================================
;; AUDITOR - AUTHENTICITY REPORTS
;; ============================================================

;; Submit an authenticity report for a chip (active auditors only)
;; A false verdict auto-flags the chip if it is currently active.
(define-public (submit-audit-report
    (chip-id       uint)
    (verdict       bool)
    (evidence-hash (buff 32))
    (notes         (string-ascii 256)))
  (begin
    (asserts! (is-auditor tx-sender) ERR-NOT-AUDITOR)
    (asserts! (chip-exists chip-id) ERR-CHIP-NOT-FOUND)
    (asserts! (is-eq (len evidence-hash) u32) ERR-INVALID-HASH)
    (let ((report-id (get-next-report-id chip-id)))
      (map-set audit-reports
        { chip-id: chip-id, report-id: report-id }
        {
          auditor:       tx-sender,
          verdict:       verdict,
          evidence-hash: evidence-hash,
          notes:         notes,
          submitted-at:  stacks-block-height
        }
      )
      ;; Auto-flag chip when auditor marks it as inauthentic
      (if (not verdict)
        (match (map-get? chips { chip-id: chip-id })
          chip (if (is-eq (get status chip) CHIP-STATUS-ACTIVE)
            (begin
              (map-set chips
                { chip-id: chip-id }
                (merge chip {
                  status:       CHIP-STATUS-FLAGGED,
                  flag-reason:  "flagged-by-auditor-report",
                  last-updated: stacks-block-height
                })
              )
              (var-set total-flagged (+ (var-get total-flagged) u1))
            )
            false
          )
          false
        )
        false
      )
      (ok report-id)
    )
  )
)

;; ============================================================
;; READ-ONLY FUNCTIONS
;; ============================================================

;; Get batch details by id
(define-read-only (get-batch (batch-id uint))
  (map-get? batches { batch-id: batch-id })
)

;; Get chip details by id
(define-read-only (get-chip (chip-id uint))
  (map-get? chips { chip-id: chip-id })
)

;; Look up a chip record by its serial hash
(define-read-only (get-chip-by-serial-hash (serial-hash (buff 32)))
  (match (map-get? serial-hash-index { serial-hash: serial-hash })
    idx (map-get? chips { chip-id: (get chip-id idx) })
    none
  )
)

;; Get chip-id by serial hash
(define-read-only (get-chip-id-by-serial-hash (serial-hash (buff 32)))
  (map-get? serial-hash-index { serial-hash: serial-hash })
)

;; Get a specific custody log entry
(define-read-only (get-custody-entry (chip-id uint) (seq uint))
  (map-get? custody-log { chip-id: chip-id, seq: seq })
)

;; Get an audit report by chip and report id
(define-read-only (get-audit-report (chip-id uint) (report-id uint))
  (map-get? audit-reports { chip-id: chip-id, report-id: report-id })
)

;; Get total number of audit reports filed for a chip
(define-read-only (get-audit-report-count (chip-id uint))
  (default-to u0 (get count (map-get? audit-report-count { chip-id: chip-id })))
)

;; Get manufacturer info
(define-read-only (get-manufacturer (address principal))
  (map-get? manufacturers { address: address })
)

;; Get auditor info
(define-read-only (get-auditor (address principal))
  (map-get? auditors { address: address })
)

;; Check if a principal is an active manufacturer
(define-read-only (is-active-manufacturer (address principal))
  (is-manufacturer address)
)

;; Check if a principal is an active auditor
(define-read-only (is-active-auditor (address principal))
  (is-auditor address)
)

;; Get batch-id by batch-code for a given manufacturer
(define-read-only (get-batch-id-by-code
    (manufacturer principal)
    (batch-code   (string-ascii 64)))
  (map-get? batch-code-index { manufacturer: manufacturer, batch-code: batch-code })
)

;; Global protocol statistics
(define-read-only (get-stats)
  {
    total-batches:  (var-get total-batches),
    total-chips:    (var-get total-chips),
    total-flagged:  (var-get total-flagged),
    total-recalled: (var-get total-recalled)
  }
)

;; Verify chip authenticity:
;;   - chip status is active
;;   - chip belongs to the expected batch
;;   - silicon fingerprint matches on-chain record
;;   - batch is sealed (manufacturer has committed)
(define-read-only (verify-chip-authenticity
    (chip-id         uint)
    (expected-batch  uint)
    (silicon-id-hash (buff 32)))
  (match (map-get? chips { chip-id: chip-id })
    chip (and
      (is-eq (get status chip) CHIP-STATUS-ACTIVE)
      (is-eq (get batch-id chip) expected-batch)
      (is-eq (get silicon-id-hash chip) silicon-id-hash)
      (match (map-get? batches { batch-id: expected-batch })
        batch (is-eq (get status batch) BATCH-STATUS-SEALED)
        false
      )
    )
    false
  )
)
