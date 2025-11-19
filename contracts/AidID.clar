(define-constant contract-owner tx-sender)
(define-constant err-unauthorized (err u100))
(define-constant err-not-found (err u101))
(define-constant err-already-exists (err u102))
(define-constant err-invalid-data (err u103))
(define-constant err-verification-failed (err u104))
(define-constant err-insufficient-reputation (err u105))
(define-constant err-recovery-not-allowed (err u106))
(define-constant err-attestation-revoked (err u110))
(define-constant err-identity-suspended (err u111))
(define-constant err-verifier-suspended (err u112))
(define-constant err-invalid-reason (err u113))
(define-constant min-reputation-for-attestation u50)
(define-constant max-emergency-contacts u5)
(define-constant reason-fraud u1)
(define-constant reason-compromise u2)
(define-constant reason-error u3)
(define-constant reason-security-request u4)
(define-constant reason-abuse u5)
(define-constant recovery-delay-blocks u1440)
(define-constant audit-event-registration u1)
(define-constant audit-event-verification u2)
(define-constant audit-event-attestation u3)
(define-constant audit-event-revocation u4)
(define-constant audit-event-emergency-contact u5)
(define-constant audit-event-guardian u6)
(define-constant audit-event-recovery u7)
(define-constant audit-event-suspension u8)
(define-constant audit-event-reputation u9)

(define-map audit-logs
  { actor: principal, nonce: uint }
  {
    event-type: uint,
    target: principal,
    block-height: uint,
    reason: uint
  }
)

(define-map audit-log-counters
  { principal: principal }
  { counter: uint }
)

(define-map identities
  { identity-id: principal }
  {
    name: (string-ascii 64),
    biometric-hash: (buff 32),
    registration-block: uint,
    is-verified: bool,
    reputation-score: uint,
    emergency-contact-count: uint,
    is-active: bool
  }
)

(define-map verifiers
  { verifier-id: principal }
  {
    organization: (string-ascii 128),
    verification-count: uint,
    is-approved: bool,
    approval-block: uint
  }
)

(define-map document-attestations
  { attestation-id: uint }
  {
    identity-id: principal,
    document-hash: (buff 32),
    document-type: (string-ascii 32),
    verifier-id: principal,
    attestation-block: uint,
    expiry-block: uint,
    is-valid: bool
  }
)

(define-map emergency-contacts
  { identity-id: principal, contact-index: uint }
  {
    contact-address: principal,
    contact-name: (string-ascii 64),
    relationship: (string-ascii 32),
    added-block: uint
  }
)

(define-map recovery-requests
  { identity-id: principal }
  {
    new-address: principal,
    requester: principal,
    request-block: uint,
    guardian-approvals: uint,
    required-approvals: uint,
    is-executed: bool
  }
)

(define-map guardians
  { identity-id: principal, guardian-address: principal }
  { approved-block: uint, is-active: bool }
)

(define-map revoked-attestations
  { attestation-id: uint }
  {
    revoked: bool,
    reason: uint,
    revocation-block: uint
  }
)

(define-map suspended-identities
  { identity-id: principal }
  {
    suspended: bool,
    reason: uint,
    suspension-block: uint
  }
)

(define-map suspended-verifiers
  { verifier-id: principal }
  {
    suspended: bool,
    reason: uint,
    suspension-block: uint
  }
)

(define-data-var attestation-nonce uint u0)
(define-data-var total-identities uint u0)
(define-data-var total-verifications uint u0)

(define-private (log-audit-event (event-type uint) (target principal) (reason uint))
  (let (
    (actor tx-sender)
    (current-counter (match (map-get? audit-log-counters { principal: actor })
      counter-data (get counter counter-data)
      u0))
    (new-counter (+ current-counter u1))
  )
    (map-set audit-log-counters { principal: actor } { counter: new-counter })
    (map-set audit-logs
      { actor: actor, nonce: current-counter }
      { event-type: event-type, target: target, block-height: stacks-block-height, reason: reason }
    )
    true
  )
)

(define-public (register-identity (name (string-ascii 64)) (biometric-hash (buff 32)))
  (let
    (
      (identity-id tx-sender)
      (current-block stacks-block-height)
    )
    (asserts! (is-eq (len name) (len name)) err-invalid-data)
    (asserts! (is-none (map-get? identities { identity-id: identity-id })) err-already-exists)
    (map-set identities
      { identity-id: identity-id }
      {
        name: name,
        biometric-hash: biometric-hash,
        registration-block: current-block,
        is-verified: false,
        reputation-score: u10,
        emergency-contact-count: u0,
        is-active: true
      }
    )
    (var-set total-identities (+ (var-get total-identities) u1))
    (log-audit-event audit-event-registration identity-id u0)
    (ok identity-id)
  )
)

(define-public (register-verifier (organization (string-ascii 128)))
  (let
    (
      (verifier-id tx-sender)
      (current-block stacks-block-height)
    )
    (asserts! (is-eq tx-sender contract-owner) err-unauthorized)
    (asserts! (is-none (map-get? verifiers { verifier-id: verifier-id })) err-already-exists)
    (map-set verifiers
      { verifier-id: verifier-id }
      {
        organization: organization,
        verification-count: u0,
        is-approved: true,
        approval-block: current-block
      }
    )
    (ok verifier-id)
  )
)

(define-public (verify-identity (identity-id principal))
  (let
    (
      (verifier-id tx-sender)
      (identity-data (unwrap! (map-get? identities { identity-id: identity-id }) err-not-found))
      (verifier-data (unwrap! (map-get? verifiers { verifier-id: verifier-id }) err-not-found))
      (identity-suspended (match (map-get? suspended-identities { identity-id: identity-id })
        suspension-data (get suspended suspension-data)
        false))
      (verifier-suspended (match (map-get? suspended-verifiers { verifier-id: verifier-id })
        suspension-data (get suspended suspension-data)
        false))
    )
    (asserts! (get is-approved verifier-data) err-unauthorized)
    (asserts! (get is-active identity-data) err-not-found)
    (asserts! (not identity-suspended) err-identity-suspended)
    (asserts! (not verifier-suspended) err-verifier-suspended)
    (map-set identities
      { identity-id: identity-id }
      (merge identity-data { is-verified: true, reputation-score: (+ (get reputation-score identity-data) u25) })
    )
    (map-set verifiers
      { verifier-id: verifier-id }
      (merge verifier-data { verification-count: (+ (get verification-count verifier-data) u1) })
    )
    (var-set total-verifications (+ (var-get total-verifications) u1))
    (log-audit-event audit-event-verification identity-id u0)
    (ok true)
  )
)

(define-public (submit-document-attestation (identity-id principal) (document-hash (buff 32)) (document-type (string-ascii 32)) (expiry-blocks uint))
  (let
    (
      (verifier-id tx-sender)
      (attestation-id (var-get attestation-nonce))
      (current-block stacks-block-height)
      (identity-data (unwrap! (map-get? identities { identity-id: identity-id }) err-not-found))
      (verifier-data (unwrap! (map-get? verifiers { verifier-id: verifier-id }) err-not-found))
      (identity-suspended (match (map-get? suspended-identities { identity-id: identity-id })
        suspension-data (get suspended suspension-data)
        false))
      (verifier-suspended (match (map-get? suspended-verifiers { verifier-id: verifier-id })
        suspension-data (get suspended suspension-data)
        false))
    )
    (asserts! (get is-approved verifier-data) err-unauthorized)
    (asserts! (get is-verified identity-data) err-verification-failed)
    (asserts! (not identity-suspended) err-identity-suspended)
    (asserts! (not verifier-suspended) err-verifier-suspended)
    (map-set document-attestations
      { attestation-id: attestation-id }
      {
        identity-id: identity-id,
        document-hash: document-hash,
        document-type: document-type,
        verifier-id: verifier-id,
        attestation-block: current-block,
        expiry-block: (+ current-block expiry-blocks),
        is-valid: true
      }
    )
    (var-set attestation-nonce (+ attestation-id u1))
    (map-set identities
      { identity-id: identity-id }
      (merge identity-data { reputation-score: (+ (get reputation-score identity-data) u15) })
    )
    (log-audit-event audit-event-attestation identity-id u0)
    (ok attestation-id)
  )
)

(define-public (add-emergency-contact (contact-address principal) (contact-name (string-ascii 64)) (relationship (string-ascii 32)))
  (let
    (
      (identity-id tx-sender)
      (identity-data (unwrap! (map-get? identities { identity-id: identity-id }) err-not-found))
      (current-contact-count (get emergency-contact-count identity-data))
      (current-block stacks-block-height)
    )
    (asserts! (get is-active identity-data) err-not-found)
    (asserts! (< current-contact-count max-emergency-contacts) err-invalid-data)
    (map-set emergency-contacts
      { identity-id: identity-id, contact-index: current-contact-count }
      {
        contact-address: contact-address,
        contact-name: contact-name,
        relationship: relationship,
        added-block: current-block
      }
    )
    (map-set identities
      { identity-id: identity-id }
      (merge identity-data { emergency-contact-count: (+ current-contact-count u1) })
    )
    (log-audit-event audit-event-emergency-contact identity-id u0)
    (ok current-contact-count)
  )
)

(define-public (add-recovery-guardian (guardian-address principal))
  (let
    (
      (identity-id tx-sender)
      (identity-data (unwrap! (map-get? identities { identity-id: identity-id }) err-not-found))
      (current-block stacks-block-height)
    )
    (asserts! (get is-verified identity-data) err-verification-failed)
    (asserts! (>= (get reputation-score identity-data) min-reputation-for-attestation) err-insufficient-reputation)
    (map-set guardians
      { identity-id: identity-id, guardian-address: guardian-address }
      { approved-block: current-block, is-active: true }
    )
    (log-audit-event audit-event-guardian identity-id u0)
    (ok guardian-address)
  )
)

(define-public (request-identity-recovery (identity-id principal) (new-address principal))
  (let
    (
      (requester tx-sender)
      (identity-data (unwrap! (map-get? identities { identity-id: identity-id }) err-not-found))
      (guardian-data (map-get? guardians { identity-id: identity-id, guardian-address: requester }))
      (current-block stacks-block-height)
    )
    (asserts! (is-some guardian-data) err-unauthorized)
    (asserts! (get is-active (unwrap-panic guardian-data)) err-unauthorized)
    (asserts! (is-none (map-get? recovery-requests { identity-id: identity-id })) err-already-exists)
    (map-set recovery-requests
      { identity-id: identity-id }
      {
        new-address: new-address,
        requester: requester,
        request-block: current-block,
        guardian-approvals: u1,
        required-approvals: u2,
        is-executed: false
      }
    )
    (log-audit-event audit-event-recovery identity-id u0)
    (ok true)
  )
)

(define-public (approve-recovery (identity-id principal))
  (let
    (
      (approver tx-sender)
      (guardian-data (unwrap! (map-get? guardians { identity-id: identity-id, guardian-address: approver }) err-unauthorized))
      (recovery-data (unwrap! (map-get? recovery-requests { identity-id: identity-id }) err-not-found))
      (new-approvals (+ (get guardian-approvals recovery-data) u1))
    )
    (asserts! (get is-active guardian-data) err-unauthorized)
    (asserts! (not (get is-executed recovery-data)) err-recovery-not-allowed)
    (map-set recovery-requests
      { identity-id: identity-id }
      (merge recovery-data { guardian-approvals: new-approvals })
    )
    (ok new-approvals)
  )
)

(define-public (execute-recovery (identity-id principal))
  (let
    (
      (recovery-data (unwrap! (map-get? recovery-requests { identity-id: identity-id }) err-not-found))
      (identity-data (unwrap! (map-get? identities { identity-id: identity-id }) err-not-found))
      (current-block stacks-block-height)
    )
    (asserts! (>= (get guardian-approvals recovery-data) (get required-approvals recovery-data)) err-recovery-not-allowed)
    (asserts! (>= current-block (+ (get request-block recovery-data) recovery-delay-blocks)) err-recovery-not-allowed)
    (asserts! (not (get is-executed recovery-data)) err-recovery-not-allowed)
    (map-delete identities { identity-id: identity-id })
    (map-set identities
      { identity-id: (get new-address recovery-data) }
      identity-data
    )
    (map-set recovery-requests
      { identity-id: identity-id }
      (merge recovery-data { is-executed: true })
    )
    (log-audit-event audit-event-recovery identity-id u0)
    (ok (get new-address recovery-data))
  )
)

(define-public (update-reputation (identity-id principal) (score-change int))
  (let
    (
      (identity-data (unwrap! (map-get? identities { identity-id: identity-id }) err-not-found))
      (current-score (get reputation-score identity-data))
      (new-score (if (> score-change 0)
                     (+ current-score (to-uint score-change))
                     (if (>= current-score (to-uint (* score-change -1)))
                         (- current-score (to-uint (* score-change -1)))
                         u0)))
    )
    (asserts! (is-eq tx-sender contract-owner) err-unauthorized)
    (map-set identities
      { identity-id: identity-id }
      (merge identity-data { reputation-score: new-score })
    )
    (log-audit-event audit-event-reputation identity-id u0)
    (ok new-score)
  )
)

(define-read-only (get-identity (identity-id principal))
  (map-get? identities { identity-id: identity-id })
)

(define-read-only (get-verifier (verifier-id principal))
  (map-get? verifiers { verifier-id: verifier-id })
)

(define-read-only (get-document-attestation (attestation-id uint))
  (map-get? document-attestations { attestation-id: attestation-id })
)

(define-read-only (get-emergency-contact (identity-id principal) (contact-index uint))
  (map-get? emergency-contacts { identity-id: identity-id, contact-index: contact-index })
)

(define-read-only (get-recovery-request (identity-id principal))
  (map-get? recovery-requests { identity-id: identity-id })
)

(define-read-only (is-guardian (identity-id principal) (guardian-address principal))
  (match (map-get? guardians { identity-id: identity-id, guardian-address: guardian-address })
    guardian-data (get is-active guardian-data)
    false
  )
)

(define-public (revoke-attestation (attestation-id uint) (reason uint))
  (let
    (
      (verifier-id tx-sender)
      (attestation-data (unwrap! (map-get? document-attestations { attestation-id: attestation-id }) err-not-found))
      (current-block stacks-block-height)
    )
    (asserts! (is-eq verifier-id (get verifier-id attestation-data)) err-unauthorized)
    (asserts! (or (is-eq reason reason-fraud) (or (is-eq reason reason-compromise) (or (is-eq reason reason-error) (or (is-eq reason reason-security-request) (is-eq reason reason-abuse))))) err-invalid-reason)
    (map-set revoked-attestations
      { attestation-id: attestation-id }
      {
        revoked: true,
        reason: reason,
        revocation-block: current-block
      }
    )
    (let ((target (get identity-id attestation-data)))
      (log-audit-event audit-event-revocation target reason)
    )
    (ok attestation-id)
  )
)

(define-public (suspend-identity (identity-id principal) (reason uint))
  (let
    (
      (current-block stacks-block-height)
      (identity-data (unwrap! (map-get? identities { identity-id: identity-id }) err-not-found))
    )
    (asserts! (is-eq tx-sender contract-owner) err-unauthorized)
    (asserts! (or (is-eq reason reason-fraud) (or (is-eq reason reason-compromise) (or (is-eq reason reason-error) (or (is-eq reason reason-abuse) (is-eq reason reason-security-request))))) err-invalid-reason)
    (map-set suspended-identities
      { identity-id: identity-id }
      {
        suspended: true,
        reason: reason,
        suspension-block: current-block
      }
    )
    (log-audit-event audit-event-suspension identity-id reason)
    (ok true)
  )
)

(define-public (unsuspend-identity (identity-id principal))
  (let
    (
      (identity-data (unwrap! (map-get? identities { identity-id: identity-id }) err-not-found))
    )
    (asserts! (is-eq tx-sender contract-owner) err-unauthorized)
    (map-set suspended-identities
      { identity-id: identity-id }
      {
        suspended: false,
        reason: u0,
        suspension-block: u0
      }
    )
    (log-audit-event audit-event-suspension identity-id u0)
    (ok true)
  )
)

(define-public (request-identity-suspension (reason uint))
  (let
    (
      (identity-id tx-sender)
      (current-block stacks-block-height)
      (identity-data (unwrap! (map-get? identities { identity-id: identity-id }) err-not-found))
    )
    (asserts! (is-eq reason reason-security-request) err-invalid-reason)
    (map-set suspended-identities
      { identity-id: identity-id }
      {
        suspended: true,
        reason: reason,
        suspension-block: current-block
      }
    )
    (log-audit-event audit-event-suspension identity-id reason)
    (ok true)
  )
)

(define-public (suspend-verifier (verifier-id principal) (reason uint))
  (let
    (
      (current-block stacks-block-height)
      (verifier-data (unwrap! (map-get? verifiers { verifier-id: verifier-id }) err-not-found))
    )
    (asserts! (is-eq tx-sender contract-owner) err-unauthorized)
    (asserts! (or (is-eq reason reason-fraud) (or (is-eq reason reason-abuse) (or (is-eq reason reason-error) (is-eq reason reason-compromise)))) err-invalid-reason)
    (map-set suspended-verifiers
      { verifier-id: verifier-id }
      {
        suspended: true,
        reason: reason,
        suspension-block: current-block
      }
    )
    (log-audit-event audit-event-suspension verifier-id reason)
    (ok true)
  )
)

(define-public (unsuspend-verifier (verifier-id principal))
  (let
    (
      (verifier-data (unwrap! (map-get? verifiers { verifier-id: verifier-id }) err-not-found))
    )
    (asserts! (is-eq tx-sender contract-owner) err-unauthorized)
    (map-set suspended-verifiers
      { verifier-id: verifier-id }
      {
        suspended: false,
        reason: u0,
        suspension-block: u0
      }
    )
    (log-audit-event audit-event-suspension verifier-id u0)
    (ok true)
  )
)

(define-read-only (get-audit-log (actor principal) (nonce uint))
  (map-get? audit-logs { actor: actor, nonce: nonce })
)

(define-read-only (get-audit-log-counter (actor principal))
  (match (map-get? audit-log-counters { principal: actor })
    counter-data (get counter counter-data)
    u0
  )
)

(define-read-only (get-contract-stats)
  {
    total-identities: (var-get total-identities),
    total-verifications: (var-get total-verifications),
    current-block: stacks-block-height
  }
)

(define-read-only (is-attestation-valid (attestation-id uint))
  (let
    (
      (is-revoked (match (map-get? revoked-attestations { attestation-id: attestation-id })
        revocation-data (get revoked revocation-data)
        false))
    )
    (match (map-get? document-attestations { attestation-id: attestation-id })
      attestation-data
        (and
          (get is-valid attestation-data)
          (< stacks-block-height (get expiry-block attestation-data))
          (not is-revoked)
        )
      false
    )
  )
)

(define-read-only (is-attestation-revoked (attestation-id uint))
  (match (map-get? revoked-attestations { attestation-id: attestation-id })
    revocation-data (get revoked revocation-data)
    false
  )
)

(define-read-only (is-identity-suspended (identity-id principal))
  (match (map-get? suspended-identities { identity-id: identity-id })
    suspension-data (get suspended suspension-data)
    false
  )
)

(define-read-only (is-verifier-suspended (verifier-id principal))
  (match (map-get? suspended-verifiers { verifier-id: verifier-id })
    suspension-data (get suspended suspension-data)
    false
  )
)

(define-read-only (get-revocation-reason (attestation-id uint))
  (match (map-get? revoked-attestations { attestation-id: attestation-id })
    revocation-data (get reason revocation-data)
    u0
  )
)

(define-read-only (get-suspension-reason (identity-id principal))
  (match (map-get? suspended-identities { identity-id: identity-id })
    suspension-data (get reason suspension-data)
    u0
  )
)
