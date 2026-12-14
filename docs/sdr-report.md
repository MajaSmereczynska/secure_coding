# Security Design Review - GroupPay

## Scope

Reviewed material:

- `SECURITY.md` (scope, intended users, assets, requirements R-01 to R-23)
- `docs/threat-model.md` (data flow diagram, trust boundaries TB1 to TB6,
  threats T-01 to T-27 and their responses)

Both were reviewed as submitted in PR #5 (commit `2d56d2a`), checked against
the code in `app/` at that commit. The review covers the design and the
requirements, not the implementation of the fixes.

## Participants

| Role | Name | GitHub |
|---|---|---|
| Author | Daniela Cojocaru | `danielacoj` |
| Reviewer | Maja Smereczynska | `MajaSmereczynska` |

Discussion took place in the PR #5 review comments and in a meeting between
author and reviewer, where the decisions below were agreed.

## Ranking

- **Must**: no real choice, the design does not meet its own requirements without it.
- **Ought**: the reviewer leans Must, but it is debatable.
- **Should**: optional, recommended.

## Study

The documents name four large assets: balances, credentials, expenses and
membership, and the server host. The DFD shows the external entities and stores
(client, webhook receiver, SQLite, `uploads/`, log, FX service), and every flow
that crosses a boundary has at least one threat. Every threat has a response,
and the two accepted risks (T-07, T-27) give a reason and a condition for
revisiting them. The requirements are written so that a test can check them.

## Inquire

Questions asked before any finding was written down:

**Q:** Can a group owner settle a debt on behalf of another member (R-12)?
**A:** No, on purpose. Moving money for someone else is the problem T-10
describes. Only the payer can settle (least privilege).

**Q:** Why eliminate archive uploads (T-15) instead of extracting them safely?
**A:** Receipts are single files, so archives are not needed. Removing the
feature is simpler than making extraction safe.

**Q:** Is the FX service (T-21) an external provider or something we run?
**A:** It is internal (`fx.internal.example` in `app/config.py:13`, zone Z4 in
the DFD). No contract or service level is attached to it.

**Q:** How long does a token stay valid?
**A:** The documents don't say. `create_token` (`app/security.py:22`) only
puts `uid` in the token.

**Q:** Which group does a receipt belong to when it is downloaded?
**A:** None. The download URL is `/api/receipts/{name}` with no group id, and
the database has no table that records receipts.

## Findings

### F-01 (Must) - Receipts are not tied to a group, so R-06 cannot be enforced

```text
Finding:          R-06 says only members may read a group's receipts, but receipts are
                  stored in one shared uploads/ directory and downloaded by name only
                  (GET /api/receipts/{name}, app/routers/reporting.py:25). Nothing links
                  a stored file to its group. TB3 (API to filesystem), asset: receipt files.
Why it matters:   the server cannot decide membership for a download, so any logged-in
                  user who learns or guesses a name reads another group's receipt.
                  The shared directory is a common mechanism between groups.
Proposed change:  record each receipt (id, group_id, server-generated name) in the
                  database and download it through /api/groups/{id}/receipts/{receipt_id}
                  with the same membership check as every other group read.
Verification:     a member of group 2 requests a receipt of group 1 and gets 403;
                  the old /api/receipts/{name} route returns 404.
Owner and date:   Daniela Cojocaru, 2026-12-14
```

### F-02 (Must) - The FX response is trusted and fails open; Transfer has no receiver

```text
Finding:          T-21 transfers the risk of a wrong rate to the "FX provider", but the
                  FX service is internal (zone Z4) with no contract, so nobody carries the
                  risk. The code also fails open: a missing rate becomes 1.0
                  (app/routers/expenses.py:35), and the call has no timeout. The response
                  section mentions rejecting failed FX calls, but no requirement says so.
                  TB5 (API to FX service), asset: balances.
Why it matters:   a broken or spoofed FX response silently stores wrong amounts, and a
                  slow FX service blocks expense creation.
Proposed change:  change T-21 to Mitigate and add a requirement: the rate must be a
                  positive, finite number in a plausible range; a missing or invalid rate,
                  an error or a timeout rejects the expense (502/503) and stores nothing.
Verification:     with the FX call mocked to return {}, {"rate": -1} and a timeout, the
                  expense is rejected and the expenses table is unchanged.
Owner and date:   Daniela Cojocaru, 2026-12-14
```

### F-03 (Ought) - Tokens never expire, and token theft has no threat row

```text
Finding:          R-01 lists "expired" tokens as rejected, but tokens carry no exp claim
                  (app/security.py:22), so no token ever expires. STRIDE S at TB1 covers
                  forged tokens (T-01, T-02) but not stolen ones. Asset: credentials.
Why it matters:   a leaked token (log, screenshot, shared device) works forever, and the
                  "expired" case in R-01 cannot be tested.
Proposed change:  add a threat for a stolen or replayed token and a requirement that
                  tokens carry exp with a short lifetime (for example 60 minutes); a token
                  past its exp gets 401.
Verification:     a token created with exp in the past gets 401 on a protected endpoint.
Owner and date:   Daniela Cojocaru, 2026-12-14
```

### F-04 (Ought) - The R-11 upper bound is too high and its examples miss the edge

```text
Finding:          R-11 allows amounts up to 100000.00, which is far above any realistic
                  shared expense. None of the listed examples sits just above the bound,
                  and 1e309 only repeats the infinity case. TB1, asset: balances.
Why it matters:   a high limit increases the damage of a single typo or malicious
                  request, and a test built from these examples would still pass with a
                  wrong bound.
Proposed change:  lower the maximum to 10000.00 and use edge values: -500, 0, NaN, inf,
                  10.001 and 10000.01 are rejected; 0.01 and 10000.00 are accepted.
Verification:     parametrized test over the rejected values plus a test for the two
                  accepted edges.
Owner and date:   Daniela Cojocaru, 2026-12-14
```

### F-05 (Should) - Accepting T-07 without a lockout

```text
Finding:          T-07 (no login rate limit) is accepted. The reviewer suggested locking
                  an account after a number of failed logins.
Why it matters:   online password guessing is unlimited until the hosting layer exists.
Proposed change:  per-account lockout after repeated failures.
Verification:     n/a (see decision below).
Owner and date:   Daniela Cojocaru, revisit before any deployment
```

## Accepted mitigations

| Finding | Decision | Change by the author |
|---|---|---|
| F-01 | Accepted | Receipts get a database record with their group; downloads go through a group-scoped route with a membership check. R-18 and R-20 are updated to match. |
| F-02 | Accepted in part | T-21 changes from Transfer to Mitigate for failures: a new requirement rejects missing or invalid rates and timeouts. The correctness of a valid-looking rate stays the FX service's responsibility. |
| F-03 | Accepted | New threat (stolen or replayed token) and a requirement for an exp claim with a short lifetime. |
| F-04 | Accepted | R-11 maximum lowered to 10000.00; examples replaced with edge values, plus a test for the accepted edges. |

## Rejected and alternative approaches

- **F-05, per-account lockout: rejected.** A lockout lets anyone lock a victim out
  by sending wrong passwords on purpose, which turns a guessing threat into a
  denial-of-service threat. T-07 stays Accepted with its revisit condition, and
  the slow hash from R-04 limits the damage. Rate limiting per client at the
  hosting layer is the preferred alternative when the app is deployed.
- **F-01, store receipts in per-group directories instead of a database record:
  rejected.** The path would still be built from request data, and the
  membership check would depend on path handling being right. A database
  record keeps one authorization path for all group data.
- **F-02, cache the last known rate when the FX service is down: rejected.** A
  stale rate is another silent wrong value. Rejecting the expense is visible to
  the user and safe.

## Follow-up

Follow-up date: 2026-12-16 (Wednesday), on PR #5 before it is merged.

| Finding | Status | Verified in |
|---|---|---|
| F-01 | Open | - |
| F-02 | Open | - |
| F-03 | Open | - |
| F-04 | Open | - |
| F-05 | Closed (rejected, recorded above) | - |

The Verification lines become tests when the code is fixed. Until those tests
exist and pass in CI, a finding counts as fixed in the design, not in the code.

## Sign-off

- Author: Daniela Cojocaru
- Reviewer: Maja Smereczynska
