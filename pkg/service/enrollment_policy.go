package service

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"thesada.app/app/pkg/pki"
)

// Enrollment decision rules, kept pure and separate from the storage in
// enrollment.go.
//
// These endpoints are unauthenticated and reachable from the public internet,
// so every rule below is load-bearing rather than defensive tidiness. Keeping
// them as functions over plain values means they are tested against the
// adversarial cases directly, not inferred from a passing integration run.

// ChallengeTTL bounds how long a proof-of-possession nonce stays usable. Short
// enough that a captured challenge is stale before it is useful, long enough
// to survive a device rebooting between announce and verify.
const ChallengeTTL = 5 * time.Minute

// EnrollmentTTL bounds how long an unclaimed row survives. Anyone can create
// rows here, so they must age out on their own.
const EnrollmentTTL = 24 * time.Hour

// HashClaimToken returns the stored form of a claim token. The token is the
// bearer credential for certificate delivery, so the database holds only a
// digest - a read of this table must not yield something replayable.
// in: plaintext token. out: lowercase hex SHA-256.
func HashClaimToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// ClaimTokenDigest is what Announce stores. A key produces HMAC-SHA256; an
// empty key keeps the legacy unsalted SHA-256 so existing rows stay valid.
// in: HMAC key (may be empty), plaintext token. out: lowercase hex digest.
func ClaimTokenDigest(key, token string) string {
	if key == "" {
		return HashClaimToken(token)
	}
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = mac.Write([]byte(token))
	return hex.EncodeToString(mac.Sum(nil))
}

// ClaimTokenAccepts reports whether presented is the token behind stored.
// Both the legacy SHA-256 and the keyed HMAC are tried, so a row written
// before the key was set still matches. Neither compare short-circuits.
// in: HMAC key, presented plaintext, stored hex digest. out: true on match.
func ClaimTokenAccepts(key, presented, storedHash string) bool {
	if presented == "" || storedHash == "" {
		return false
	}
	legacy := HashClaimToken(presented)
	keyed := ClaimTokenDigest(key, presented)
	a := subtle.ConstantTimeCompare([]byte(legacy), []byte(storedHash))
	b := subtle.ConstantTimeCompare([]byte(keyed), []byte(storedHash))
	return (a | b) == 1
}

// ClaimTokenMatches compares a presented token against a stored SHA-256 in
// constant time. A byte-by-byte early exit here leaks the token one character
// at a time to anyone who can measure the endpoint.
// in: presented plaintext token, stored hex hash. out: true on match.
func ClaimTokenMatches(presented, storedHash string) bool {
	return ClaimTokenAccepts("", presented, storedHash)
}

// DeviceHold is who holds a device id, seen from one tenant's devices row.
type DeviceHold int

const (
	HoldNone      DeviceHold = iota // unpaired and unclaimed: already revoked
	HoldHere                        // paired here, or claimed only by this tenant
	HoldElsewhere                   // another tenant has claimed the id
)

// DeviceHolder: a claim by any other tenant means the unit moved on, whatever
// this row still says. in: tenant, row paired, claimed-by tenants. out: hold.
func DeviceHolder(tenantID string, paired bool, claimedBy []string) DeviceHold {
	hold := HoldNone
	if paired {
		hold = HoldHere
	}
	for _, t := range claimedBy {
		if t != tenantID {
			return HoldElsewhere
		}
		hold = HoldHere
	}
	return hold
}

// ClaimFailureCap is how many wrong codes the claim form accepts for one
// device id. Only the earliest verified row's announce clears the counter.
const ClaimFailureCap = 10

// ClaimFailuresExhausted reports whether a device id is locked out of the
// claim form. in: failures so far. out: true when another try must wait.
func ClaimFailuresExhausted(failures int) bool {
	return failures >= ClaimFailureCap
}

// ClaimLockClears is true only for the earliest verified row that holds its token.
// in: owns the stored token, verified_at, an older verified row exists. out: clear all.
func ClaimLockClears(ownsCode bool, verifiedAt *time.Time, olderVerified bool) bool {
	return ownsCode && verifiedAt != nil && !olderVerified
}

// ClaimLockOlder reports whether other blocks this row from clearing the lock.
// in: this verified_at and pubkey, other verified_at and pubkey. out: other wins.
func ClaimLockOlder(thisAt, otherAt time.Time, thisPub, otherPub string) bool {
	if otherAt.Before(thisAt) {
		return true
	}
	return otherAt.Equal(thisAt) && otherPub < thisPub
}

// ClaimFormPrefill keeps a device id and an 8-digit code only when each has
// the shape the form can use. Anything else is dropped, not echoed.
// in: raw device id, raw code. out: usable id, usable code; either may be "".
func ClaimFormPrefill(deviceID, code string) (string, string) {
	deviceID = strings.TrimSpace(deviceID)
	code = strings.TrimSpace(code)
	if !pki.ValidDeviceID(deviceID) {
		deviceID = ""
	}
	if len(code) != 8 {
		return deviceID, ""
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return deviceID, ""
		}
	}
	return deviceID, code
}

// ChallengeUsable reports whether a stored challenge may still be answered.
//
// An absent challenge is not an error state: it means the challenge was
// already consumed. Treating "consumed" and "expired" identically is what
// makes the nonce single-use, and it keeps the endpoint from telling an
// attacker which of the two happened.
// in: stored challenge, its expiry, now. out: true when answerable.
func ChallengeUsable(challenge string, expiresAt *time.Time, now time.Time) bool {
	if challenge == "" || expiresAt == nil {
		return false
	}
	return now.Before(*expiresAt)
}

// ProofAllowed reports whether a caller may still prove possession on a row.
//
// Announcing is always allowed - see the announce handler for why refusing it
// would turn the endpoint into an enumeration oracle. Proving is not: once a
// certificate has been delivered the row is sealed, or a leaked claim token
// could be redeemed a second time. Recovering from there is an explicit
// re-pair, which clears the row.
// in: cert_delivered_at. out: true when the proof may be judged.
func ProofAllowed(certDeliveredAt *time.Time) bool {
	return certDeliveredAt == nil
}

// PubkeyStable asserts a presented pubkey belongs to the row it was loaded
// against - the check that catches a lookup returning somebody else's row.
// It does NOT bind a device_id to a unit; guessed-id squatters land on their
// own row and get nothing (docs/invariants.md, enrollment oracle table).
// in: stored pubkey (empty when new), presented pubkey.
// out: true when the presented key is the row's key.
func PubkeyStable(stored, presented string) bool {
	if presented == "" {
		return false
	}
	if stored == "" {
		return true
	}
	return subtle.ConstantTimeCompare([]byte(stored), []byte(presented)) == 1
}

// ClaimTokenFrozen reports whether the claim token may still be rotated.
//
// The device sends one seeded claim code and never rotates it. A changed token
// is accepted before proof only as defence in depth (a reflashed unit, --force).
// After proof a change is fatal. Announce is unauthenticated, device_id is
// readable from the soft-AP BSSID and the pubkey is public by construction, so
// an attacker in radio range could re-announce with a token of their choosing;
// if verified_at survived that, they could then poll the cert endpoint and be
// handed the device's certificate AND private key.
// in: verified_at. out: true when the stored token must not change.
func ClaimTokenFrozen(verifiedAt *time.Time) bool {
	return verifiedAt != nil
}

// DeliverAllowed reports whether the certificate may be handed to the device.
//
// All four conditions are required, and the order they are written here is not
// the order they matter: verified proves the caller holds the device key,
// claimed proves a human authorised it, and not-yet-delivered makes the whole
// exchange one-shot.
// in: verified_at, claimed_at, cert_delivered_at. out: true when deliverable.
func DeliverAllowed(verifiedAt, claimedAt, certDeliveredAt *time.Time) bool {
	if verifiedAt == nil || claimedAt == nil {
		return false
	}
	return certDeliveredAt == nil
}

// ClaimAllowed reports whether a user may claim this enrollment.
//
// First claim wins. A device that is already claimed stays claimed even if the
// claim token leaks afterwards, so the race is decided once rather than
// continuously.
// in: verified_at, claimed_at. out: true when claimable.
func ClaimAllowed(verifiedAt, claimedAt *time.Time) bool {
	return verifiedAt != nil && claimedAt == nil
}

// ClaimRetryAllowed reports whether an already-claimed row may be claimed
// again by the tenant that holds it. Only the same tenant, so first-claim-wins
// still decides the race; this only lets a half-finished claim be replayed.
// in: claimed_at, claimed_by_tenant, claiming tenant. out: true when replayable.
func ClaimRetryAllowed(claimedAt *time.Time, claimedByTenant *string, tenantID string) bool {
	if claimedAt == nil || claimedByTenant == nil || tenantID == "" {
		return false
	}
	return *claimedByTenant == tenantID
}

// DeviceTopicPrefix builds the MQTT topic prefix for a claimed device.
//
// One function, two callers that MUST agree: the claim path writes this into
// the broker ACL, and the enrollment API hands the same string to the device.
// If they ever disagree the device publishes on a topic its own ACL denies,
// and the only symptom is silence. Two copies of this format string would
// drift eventually; one cannot.
// in: topic root (empty falls back to "thesada"), tenant id, device id.
// out: prefix.
func DeviceTopicPrefix(root, tenantID, deviceID string) string {
	if root == "" {
		root = "thesada"
	}
	return root + "/" + tenantID + "/" + deviceID
}

// DeviceCertCN builds the certificate CN, which is also the dynsec username
// via use_identity_as_username - same drift argument as DeviceTopicPrefix.
// in: tenant id, device id. out: CN.
func DeviceCertCN(tenantID, deviceID string) string {
	return fmt.Sprintf("thesada-%s-%s", tenantID, deviceID)
}
