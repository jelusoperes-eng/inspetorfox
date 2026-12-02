# Security Specification — ESTUDO PCMG (Firestore & Auth)

## 1. Data Invariants
- **PII Isolation**: Student email addresses and account approval states live exclusively in `/users/{userId}` and are readable only by the owning user (`uid == request.auth.uid`) or a verified administrator (`jelusoperes@gmail.com` or `/admins/{uid}`).
- **Approval Gate**: Newly registered accounts start with `role: 'student'` and `status: 'pending'`. Students cannot self-approve or escalate `role` to `'admin'`.
- **Ranking Gate**: Only verified, approved users (`status == 'approved'`) or admins can create/update their own `/ranking/{entryId}` entry; `/ranking` never stores `email` or private fields.
- **Temporal Integrity**: `createdAt` (immutable) and `updatedAt` must match `request.time` on Firestore writes.

## 2. Adversarial Test Vectors ("Dirty Dozen" Scenarios)
1. **Unauthenticated read on `/users/{uid}`** -> `PERMISSION_DENIED` (`isOwner || isAdmin` fails).
2. **Self-promotion on create (`role: 'admin'`)** -> `PERMISSION_DENIED` (`incoming().role == 'student'` enforced for non-admin).
3. **Self-approval on create (`status: 'approved'`)** -> `PERMISSION_DENIED` (`incoming().status == 'pending'` enforced for non-admin).
4. **Privilege escalation on update (`role: 'admin'` or `status: 'approved'`)** -> `PERMISSION_DENIED` (`affectedKeys().hasOnly(...)` + equality invariant blocks `role`/`status` mutations by owners).
5. **Cross-user PII read (`get /users/otherUid` by non-admin)** -> `PERMISSION_DENIED`.
6. **Blanket list query on `/users` by student** -> `PERMISSION_DENIED` (`existing().uid == request.auth.uid` enforced).
7. **Shadow ghost field (`isVerified: true` in `/users` or `/ranking`)** -> `PERMISSION_DENIED` (`hasOnly(...)` rejects unknown keys).
8. **Pending user writing to `/ranking/{uid}`** -> `PERMISSION_DENIED` (`get(/users/uid).data.status == 'approved'` rejects pending/rejected users).
9. **Spoofed timestamp (`createdAt != request.time`)** -> `PERMISSION_DENIED`.
10. **Oversized ID poisoning (`userId` > 128 chars or invalid chars)** -> `PERMISSION_DENIED` (`isValidId` regex + size guard).
11. **Oversized string poisoning (`bio` > 280 chars)** -> `PERMISSION_DENIED`.
12. **Unverified email spoofing admin (`email == 'jelusoperes@gmail.com', email_verified == false`)** -> `PERMISSION_DENIED` (`email_verified == true` required).
