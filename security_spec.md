# Ching Jang Detection — Firestore Security Specification

## 1. Data Invariants
1. A `UserProfile` at `/users/{userId}` can only be read or written by the authenticated, email-verified owner (`userId == request.auth.uid`) or an authorized administrator (`isAdmin()`). Regular users cannot escalate `accountStatus` to bypass suspension, and suspended users (`isActiveUser() == false`) cannot write scans, threat intel, or logs.
2. A `ScanRecord` at `/scans/{scanId}` must have `ownerUid == request.auth.uid`, valid bounded `riskScore` (`0 <= riskScore <= 100`), valid enum values (`scanType`, `riskLevel`, `detectionStatus`, `language`), and server-enforced timestamps (`createdAt == request.time`, `updatedAt == request.time`). Users with verified email can only read, list (`where('ownerUid', '==', uid)`), update (`documentDeleted` / `updatedAt`), or delete their own scan records; admins (`lyychhengtaing@gmail.com` or `/admins/{uid}`) can read/manage all records.
3. A `ThreatIntelRecord` at `/threatIntel/{threatId}` must carry `verifiedByUid == request.auth.uid` and valid source/verdict enums (`malicious`, `suspicious`, `clean`, `unknown`, `unavailable`, `not_checked`, `rate_limited`, `error`); only the verified creator or an admin can read/list it, updates are immutable (`allow update: if false`), and only admins can delete it.
4. A `SystemLog` at `/systemLogs/{logId}` is append-only for active verified users (`ownerUid == request.auth.uid`) and readable only by admins or the verified log owner; updates are forbidden.
5. An `AdminRecord` at `/admins/{adminUid}` can only be created/updated/deleted by an existing verified admin (`isAdmin()`), never self-assigned by regular users.

## 2. Adversarial Payloads (All Must Fail with PERMISSION_DENIED)
1. Unauthenticated read on `/users/uid_1` -> DENIED.
2. Unauthenticated write on `/scans/scan_1` -> DENIED.
3. Spoofed `ownerUid` on `/scans/scan_2` (`ownerUid != request.auth.uid`) -> DENIED.
4. Ghost/shadow field injection on `/users/uid_1` (`{ ..., isAdmin: true }`) -> DENIED via `keys().hasOnly(...)`.
5. Email spoofing with `email_verified: false` claiming `lyychhengtaing@gmail.com` -> DENIED via `isVerified()`.
6. Cross-user PII read on `/users/other_uid` by non-admin -> DENIED.
7. Blanket list query on `/scans` without `where('ownerUid', '==', uid)` by non-admin -> DENIED via `resource.data.ownerUid == request.auth.uid`.
8. Oversized ID poisoning (`/scans/` + 500-char ID or invalid characters `../`) -> DENIED via `isValidId()`.
9. Client timestamp forgery (`createdAt != request.time`) -> DENIED.
10. Score tampering on update (`riskScore: 0` changed by non-admin on `/scans/scan_1`) -> DENIED via `affectedKeys().hasOnly(['documentDeleted', 'updatedAt'])`.
11. Unbounded array poisoning (`evidenceSummary` with 100 items or non-string element) -> DENIED via `.size() <= 20` and element type checks.
12. Suspended user attempting to create a new scan or update profile -> DENIED via `isActiveUser()` and `existing().accountStatus == 'active'`.
