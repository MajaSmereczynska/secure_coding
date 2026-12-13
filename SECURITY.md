# Security - GroupPay

## Scope

GroupPay is a shared-expense REST API (FastAPI + SQLite) developed for the
Secure Coding course. This document covers what is in this repository:

- the HTTP API: everything under `/api`, plus `/health` and `/admin/refund`;
- the SQLite database `grouppay.db` (users, groups, memberships, expenses, balances);
- receipt files stored in `uploads/`;
- outbound calls to the currency (FX) service and to settlement webhooks;
- the application log.

Out of scope: any frontend (there is none in this repository), hosting and
network infrastructure (the app is not deployed), and the internals of the FX
service.

The starter code is intentionally insecure. The requirements below describe
the target behaviour; most of them are **not met yet**. The threat model in
[`docs/threat-model.md`](docs/threat-model.md) explains where each requirement
comes from.

## Intended users

| Role | Who | May do |
|---|---|---|
| Anonymous caller | Anyone on the network | Register, log in, call `/health`. Nothing else. |
| Registered user | Holder of a valid token | Create a group (and become its owner). |
| Group member | User listed in `memberships` for a group | Read that group's details, expenses and balances; add expenses; upload and download receipts; settle their own debts in that group. |
| Group owner | Member with role `owner` | Everything a member can do, plus manage the group's membership. |
| Operator | Person running the service | Administrative actions such as refunds. There is no operator role in the code yet. |

## Assets

Ranked with T-shirt sizes (L = must protect, M = valuable, S = minor).

| Asset | Size | What must hold |
|---|---|---|
| Balances and settlements (`users.balance_cents`) | L | Integrity: money only moves when the payer agrees, and never disappears or is created. |
| Credentials: password hashes, JWT signing secret | L | Confidentiality: stolen credentials allow impersonating any user. |
| Expenses and group membership | L | Confidentiality between groups; integrity of who owes what. |
| Server host (code execution, filesystem) | L | Integrity: callers must not run code or write files outside `uploads/`. |
| Secrets in configuration (cloud keys, backup API key, DB password) | M | Confidentiality: they unlock systems outside GroupPay. |
| Personal data: emails, payer names, receipt contents | M | Confidentiality: only the user and their group members see it. |
| Receipt files | M | Integrity and confidentiality; availability of disk space. |
| Service availability | M | The API stays usable for legitimate users. |
| Group names, `/health` | S | Low sensitivity. |

## Security requirements

Each requirement is written so that a test can prove or disprove it.

### Authentication and tokens

```text
R-01 Protected endpoints require a valid token. A request without a token, or with
     a malformed, expired, unsigned (alg=none) or wrongly signed token, gets 401.
     Test: test_unsigned_token_rejected, test_wrong_key_token_rejected

R-02 No credentials are stored in the repository: not the token signing secret,
     cloud keys, API keys or the database password. The signing secret is at least
     32 random bytes and is loaded from the environment.
     Test: a secret scan of the current source reports no findings

R-03 Login failures look the same: an unknown email and a wrong password both
     return 401 with the body {"detail": "invalid email or password"}.
     Test: test_login_failures_are_identical

R-04 Passwords are stored with a salted, slow hash: registering two users with the
     same password produces two different stored hashes, and both can still log in.
     Test: test_same_password_different_hashes

R-05 Passwords and tokens never appear in the application log.
     Test: test_register_does_not_log_password (inspect captured log records)
```

### Authorization (group membership)

```text
R-06 A caller who is not a member of the requested group must not be able to read
     its details, expenses, balances or receipts. An anonymous request gets 401;
     an authenticated non-member gets 403.
     Test: test_non_member_gets_403, test_anonymous_gets_401

R-07 Only members of a group can add expenses, upload receipts or settle debts in
     that group. Anonymous requests get 401; authenticated non-members get 403.
     Test: test_non_member_cannot_add_expense

R-08 Creating a group requires authentication; the creator becomes its owner.
     An anonymous request gets 401 and no group is created.
     Test: test_anonymous_cannot_create_group

R-09 The list of groups returns only groups the caller belongs to.
     Test: test_group_list_shows_only_own_groups

R-10 No user can trigger a refund. Until an operator role exists, /admin/refund is
     removed and returns 404; once it exists, any non-operator caller gets 401 or 403.
     Test: test_member_cannot_call_admin_refund
```

### Money integrity

```text
R-11 Amounts must be positive, finite, have at most 2 decimal places and be at most
     100000.00. Anything else (for example -500, 0, NaN, 1e309, 10.001) gets 422.
     Test: parametrized test_invalid_amount_rejected

R-12 A settlement can only take money from the caller: the payer is taken from the
     token, not from a request parameter. A request that tries to debit another
     user gets 403 and no balance changes.
     Test: test_cannot_settle_on_behalf_of_another_user

R-13 A settlement either debits and credits together or changes nothing. Settling to
     a user who does not exist or is not in the group is rejected, and the payer's
     balance stays the same.
     Test: test_settlement_to_unknown_user_changes_nothing

R-14 Settlements and new expenses are recorded in the log with timestamp, actor id,
     group id, operation and result, without passwords or tokens.
     Test: test_settlement_is_audited
```

### Input handling and interpreters

```text
R-15 User input never changes the structure of a SQL query. Logging in with the
     email "' OR '1'='1' --" and any password gets 401, and no other user's data is
     returned anywhere.
     Test: test_sql_injection_login_rejected

R-16 Report import accepts only JSON up to 1 MB. A pickle payload is rejected with
     4xx and is never deserialized (no side effect on the server).
     Test: test_pickle_report_rejected

R-17 Currency is one of EUR, USD, GBP; any other value gets 422 and no request is
     sent to the FX service.
     Test: test_unknown_currency_rejected
```

### Files

```text
R-18 Uploaded receipts are stored only inside uploads/ under a server-generated
     name. An upload named ../../outside.txt does not create any file outside
     uploads/.
     Test: test_receipt_traversal_stays_in_uploads

R-19 Receipts are limited to PNG, JPEG and PDF and to 5 MB. Larger uploads get 413;
     other types, including archives, get 422.
     Test: test_large_receipt_gets_413, test_archive_receipt_rejected

R-20 Downloading a receipt never renders it in the browser: responses use
     Content-Disposition: attachment and X-Content-Type-Options: nosniff, and a name
     containing ../ gets 404 or 422.
     Test: test_receipt_download_headers, test_receipt_download_traversal
```

### Outbound requests and responses

```text
R-21 Settlement webhooks are only sent to https URLs on a configured allowlist. Any
     other URL (including localhost, private IP ranges and cloud metadata addresses)
     gets 422 and no request is sent.
     Test: test_webhook_to_internal_address_rejected

R-22 Error responses never contain exception messages, stack traces, SQL or file
     paths; a 500 returns a generic message and a request id.
     Test: test_error_response_is_generic

R-23 Cross-origin requests with credentials are accepted only from explicitly
     configured origins.
     Test: test_cors_rejects_unknown_origin
```

## Reporting a vulnerability

This is a course project and is not deployed. If you find a security problem,
open a private security advisory on the GitHub repository instead of a public
issue.
