;; Digital Identity & KYC Verification System
;; A decentralized identity management and KYC verification platform on Stacks
;; Enables users to create, manage, and verify reusable digital credentials

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-already-exists (err u102))
(define-constant err-unauthorized (err u103))
(define-constant err-invalid-verifier (err u104))
(define-constant err-invalid-level (err u105))
(define-constant err-no-access (err u106))
(define-constant err-expired (err u107))
(define-constant err-invalid-input (err u108))
(define-constant err-identity-exists (err u109))

;; Verification level constants
(define-constant level-unverified u0)
(define-constant level-basic u1)
(define-constant level-intermediate u2)
(define-constant level-advanced u3)
(define-constant level-premium u4)

;; Data Variables
(define-data-var identity-counter uint u0)
(define-data-var verifier-counter uint u0)
(define-data-var credential-counter uint u0)

;; Data Maps

;; Main identity registry
(define-map identities
    principal
    {
        identity-id: uint,
        full-name-hash: (buff 32),
        date-of-birth-hash: (buff 32),
        country-code: (string-ascii 3),
        verification-level: uint,
        is-active: bool,
        created-at: uint,
        updated-at: uint,
        verified-at: uint,
        verified-by: (optional principal),
        expiration-block: uint,
        credential-count: uint,
        metadata-uri: (optional (string-utf8 256))
    }
)

;; Authorized verifiers registry
(define-map authorized-verifiers
    principal
    {
        verifier-id: uint,
        organization-name: (string-utf8 100),
        is-active: bool,
        registered-at: uint,
        verification-count: uint,
        max-verification-level: uint,
        reputation-score: uint
    }
)

;; Access permissions for verifiers
(define-map access-grants
    { identity: principal, verifier: principal }
    {
        granted-at: uint,
        expires-at: uint,
        access-level: uint,
        is-active: bool,
        granted-attributes: (list 10 (string-ascii 50))
    }
)

;; Verification history
(define-map verification-history
    { identity: principal, verification-id: uint }
    {
        verifier: principal,
        verification-level: uint,
        verified-at: uint,
        expires-at: uint,
        notes-hash: (buff 32),
        is-valid: bool
    }
)

;; Identity credentials storage
(define-map credentials
    { identity: principal, credential-id: uint }
    {
        credential-type: (string-ascii 50),
        credential-hash: (buff 32),
        issuer: principal,
        issued-at: uint,
        expires-at: uint,
        is-verified: bool,
        verification-level: uint
    }
)

;; Verification request tracking
(define-map verification-requests
    uint
    {
        requester: principal,
        identity: principal,
        requested-level: uint,
        status: (string-ascii 20),
        created-at: uint,
        processed-at: uint
    }
)

;; Counter for verification history
(define-map identity-verification-count
    principal
    uint
)

;; Read-only functions

;; Get identity information
(define-read-only (get-identity (user principal))
    (ok (map-get? identities user))
)

;; Get verification status
(define-read-only (get-verification-status (user principal))
    (match (map-get? identities user)
        identity (ok (get verification-level identity))
        err-not-found
    )
)

;; Check if address has access to identity
(define-read-only (check-access (identity principal) (verifier principal))
    (match (map-get? access-grants { identity: identity, verifier: verifier })
        grant (ok (and (get is-active grant) (> (get expires-at grant) stacks-block-height)))
        (ok false)
    )
)

;; Check if principal is an authorized verifier
(define-read-only (is-authorized-verifier (verifier principal))
    (match (map-get? authorized-verifiers verifier)
        verifier-data (ok (get is-active verifier-data))
        (ok false)
    )
)

;; Get verifier information
(define-read-only (get-verifier-info (verifier principal))
    (ok (map-get? authorized-verifiers verifier))
)

;; Get credential count for identity
(define-read-only (get-credential-count (user principal))
    (match (map-get? identities user)
        identity (ok (get credential-count identity))
        err-not-found
    )
)

;; Get specific credential
(define-read-only (get-credential (user principal) (credential-id uint))
    (ok (map-get? credentials { identity: user, credential-id: credential-id }))
)

;; Get identity age in blocks
(define-read-only (get-identity-age (user principal))
    (match (map-get? identities user)
        identity (ok (- stacks-block-height (get created-at identity)))
        err-not-found
    )
)

;; Get verification history entry
(define-read-only (get-verification-record (user principal) (verification-id uint))
    (ok (map-get? verification-history { identity: user, verification-id: verification-id }))
)

;; Check if identity is expired
(define-read-only (is-identity-expired (user principal))
    (match (map-get? identities user)
        identity (ok (>= stacks-block-height (get expiration-block identity)))
        err-not-found
    )
)

;; Get access grant details
(define-read-only (get-access-grant (identity principal) (verifier principal))
    (ok (map-get? access-grants { identity: identity, verifier: verifier }))
)

;; Private functions

;; Validate verification level
(define-private (is-valid-verification-level (level uint))
    (and (>= level level-unverified) (<= level level-premium))
)

;; Check if caller is contract owner
(define-private (is-contract-owner)
    (is-eq tx-sender contract-owner)
)

;; Check if identity exists
(define-private (identity-exists (user principal))
    (is-some (map-get? identities user))
)

;; Public functions

;; Register a new digital identity
(define-public (register-identity 
    (full-name-hash (buff 32))
    (dob-hash (buff 32))
    (country (string-ascii 3))
    (metadata-uri (optional (string-utf8 256)))
)
    (let
        (
            (caller tx-sender)
            (new-id (+ (var-get identity-counter) u1))
        )
        (asserts! (not (identity-exists caller)) err-identity-exists)
        (asserts! (> (len country) u0) err-invalid-input)
        
        (map-set identities caller
            {
                identity-id: new-id,
                full-name-hash: full-name-hash,
                date-of-birth-hash: dob-hash,
                country-code: country,
                verification-level: level-unverified,
                is-active: true,
                created-at: stacks-block-height,
                updated-at: stacks-block-height,
                verified-at: u0,
                verified-by: none,
                expiration-block: (+ stacks-block-height u52560),
                credential-count: u0,
                metadata-uri: metadata-uri
            }
        )
        
        (map-set identity-verification-count caller u0)
        (var-set identity-counter new-id)
        (ok new-id)
    )
)

;; Update identity information
(define-public (update-identity-data
    (full-name-hash (buff 32))
    (dob-hash (buff 32))
    (country (string-ascii 3))
    (metadata-uri (optional (string-utf8 256)))
)
    (let
        (
            (caller tx-sender)
            (current-identity (unwrap! (map-get? identities caller) err-not-found))
        )
        (map-set identities caller
            (merge current-identity
                {
                    full-name-hash: full-name-hash,
                    date-of-birth-hash: dob-hash,
                    country-code: country,
                    metadata-uri: metadata-uri,
                    updated-at: stacks-block-height
                }
            )
        )
        (ok true)
    )
)

;; Grant access to a verifier
(define-public (grant-access
    (verifier principal)
    (duration uint)
    (access-level uint)
    (attributes (list 10 (string-ascii 50)))
)
    (let
        (
            (caller tx-sender)
        )
        (asserts! (identity-exists caller) err-not-found)
        (asserts! (unwrap! (is-authorized-verifier verifier) err-invalid-verifier) err-invalid-verifier)
        (asserts! (is-valid-verification-level access-level) err-invalid-level)
        
        (map-set access-grants
            { identity: caller, verifier: verifier }
            {
                granted-at: stacks-block-height,
                expires-at: (+ stacks-block-height duration),
                access-level: access-level,
                is-active: true,
                granted-attributes: attributes
            }
        )
        (ok true)
    )
)

;; Revoke access from a verifier
(define-public (revoke-access (verifier principal))
    (let
        (
            (caller tx-sender)
            (current-grant (unwrap! (map-get? access-grants { identity: caller, verifier: verifier }) err-not-found))
        )
        (map-set access-grants
            { identity: caller, verifier: verifier }
            (merge current-grant { is-active: false })
        )
        (ok true)
    )
)

;; Verify an identity (verifier only)
(define-public (verify-identity
    (user principal)
    (verification-level uint)
    (notes-hash (buff 32))
    (expiration-duration uint)
)
    (let
        (
            (caller tx-sender)
            (verifier-info (unwrap! (map-get? authorized-verifiers caller) err-unauthorized))
            (identity-data (unwrap! (map-get? identities user) err-not-found))
            (verification-count (default-to u0 (map-get? identity-verification-count user)))
            (new-verification-id (+ verification-count u1))
        )
        (asserts! (get is-active verifier-info) err-unauthorized)
        (asserts! (is-valid-verification-level verification-level) err-invalid-level)
        (asserts! (<= verification-level (get max-verification-level verifier-info)) err-unauthorized)
        (asserts! (unwrap! (check-access user caller) err-no-access) err-no-access)
        
        ;; Update identity verification level
        (map-set identities user
            (merge identity-data
                {
                    verification-level: verification-level,
                    verified-at: stacks-block-height,
                    verified-by: (some caller),
                    expiration-block: (+ stacks-block-height expiration-duration),
                    updated-at: stacks-block-height
                }
            )
        )
        
        ;; Record verification history
        (map-set verification-history
            { identity: user, verification-id: new-verification-id }
            {
                verifier: caller,
                verification-level: verification-level,
                verified-at: stacks-block-height,
                expires-at: (+ stacks-block-height expiration-duration),
                notes-hash: notes-hash,
                is-valid: true
            }
        )
        
        ;; Update counters
        (map-set identity-verification-count user new-verification-id)
        (map-set authorized-verifiers caller
            (merge verifier-info
                {
                    verification-count: (+ (get verification-count verifier-info) u1)
                }
            )
        )
        
        (ok new-verification-id)
    )
)

;; Update verification level (verifier only)
(define-public (update-verification-level (user principal) (new-level uint))
    (let
        (
            (caller tx-sender)
            (verifier-info (unwrap! (map-get? authorized-verifiers caller) err-unauthorized))
            (identity-data (unwrap! (map-get? identities user) err-not-found))
        )
        (asserts! (get is-active verifier-info) err-unauthorized)
        (asserts! (is-valid-verification-level new-level) err-invalid-level)
        (asserts! (<= new-level (get max-verification-level verifier-info)) err-unauthorized)
        
        (map-set identities user
            (merge identity-data
                {
                    verification-level: new-level,
                    updated-at: stacks-block-height
                }
            )
        )
        (ok true)
    )
)

;; Add a credential to identity
(define-public (add-credential
    (credential-type (string-ascii 50))
    (credential-hash (buff 32))
    (expires-at uint)
)
    (let
        (
            (caller tx-sender)
            (identity-data (unwrap! (map-get? identities caller) err-not-found))
            (current-count (get credential-count identity-data))
            (new-count (+ current-count u1))
        )
        (map-set credentials
            { identity: caller, credential-id: new-count }
            {
                credential-type: credential-type,
                credential-hash: credential-hash,
                issuer: caller,
                issued-at: stacks-block-height,
                expires-at: expires-at,
                is-verified: false,
                verification-level: level-unverified
            }
        )
        
        (map-set identities caller
            (merge identity-data { credential-count: new-count })
        )
        
        (ok new-count)
    )
)

;; Verify a specific credential (verifier only)
(define-public (verify-credential
    (user principal)
    (credential-id uint)
    (verification-level uint)
)
    (let
        (
            (caller tx-sender)
            (verifier-info (unwrap! (map-get? authorized-verifiers caller) err-unauthorized))
            (credential-data (unwrap! (map-get? credentials { identity: user, credential-id: credential-id }) err-not-found))
        )
        (asserts! (get is-active verifier-info) err-unauthorized)
        (asserts! (unwrap! (check-access user caller) err-no-access) err-no-access)
        (asserts! (is-valid-verification-level verification-level) err-invalid-level)
        
        (map-set credentials
            { identity: user, credential-id: credential-id }
            (merge credential-data
                {
                    is-verified: true,
                    verification-level: verification-level
                }
            )
        )
        (ok true)
    )
)

;; Register a new authorized verifier (owner only)
(define-public (register-verifier
    (verifier principal)
    (org-name (string-utf8 100))
    (max-level uint)
)
    (let
        (
            (new-verifier-id (+ (var-get verifier-counter) u1))
        )
        (asserts! (is-contract-owner) err-owner-only)
        (asserts! (is-none (map-get? authorized-verifiers verifier)) err-already-exists)
        (asserts! (is-valid-verification-level max-level) err-invalid-level)
        
        (map-set authorized-verifiers verifier
            {
                verifier-id: new-verifier-id,
                organization-name: org-name,
                is-active: true,
                registered-at: stacks-block-height,
                verification-count: u0,
                max-verification-level: max-level,
                reputation-score: u100
            }
        )
        
        (var-set verifier-counter new-verifier-id)
        (ok new-verifier-id)
    )
)

;; Remove or deactivate a verifier (owner only)
(define-public (remove-verifier (verifier principal))
    (let
        (
            (verifier-data (unwrap! (map-get? authorized-verifiers verifier) err-not-found))
        )
        (asserts! (is-contract-owner) err-owner-only)
        
        (map-set authorized-verifiers verifier
            (merge verifier-data { is-active: false })
        )
        (ok true)
    )
)

;; Update verifier reputation (owner only)
(define-public (update-verifier-reputation (verifier principal) (new-score uint))
    (let
        (
            (verifier-data (unwrap! (map-get? authorized-verifiers verifier) err-not-found))
        )
        (asserts! (is-contract-owner) err-owner-only)
        (asserts! (<= new-score u1000) err-invalid-input)
        
        (map-set authorized-verifiers verifier
            (merge verifier-data { reputation-score: new-score })
        )
        (ok true)
    )
)

;; Extend identity expiration
(define-public (extend-expiration (additional-blocks uint))
    (let
        (
            (caller tx-sender)
            (identity-data (unwrap! (map-get? identities caller) err-not-found))
            (current-expiration (get expiration-block identity-data))
        )
        (map-set identities caller
            (merge identity-data
                {
                    expiration-block: (+ current-expiration additional-blocks),
                    updated-at: stacks-block-height
                }
            )
        )
        (ok true)
    )
)

;; Deactivate identity
(define-public (deactivate-identity)
    (let
        (
            (caller tx-sender)
            (identity-data (unwrap! (map-get? identities caller) err-not-found))
        )
        (map-set identities caller
            (merge identity-data
                {
                    is-active: false,
                    updated-at: stacks-block-height
                }
            )
        )
        (ok true)
    )
)

;; Reactivate identity
(define-public (reactivate-identity)
    (let
        (
            (caller tx-sender)
            (identity-data (unwrap! (map-get? identities caller) err-not-found))
        )
        (asserts! (not (unwrap! (is-identity-expired caller) err-not-found)) err-expired)
        
        (map-set identities caller
            (merge identity-data
                {
                    is-active: true,
                    updated-at: stacks-block-height
                }
            )
        )
        (ok true)
    )
)

;; title: identity-verification
;; version:
;; summary:
;; description:

;; traits
;;

;; token definitions
;;

;; constants
;;

;; data vars
;;

;; data maps
;;

;; public functions
;;

;; read only functions
;;

;; private functions
;;

