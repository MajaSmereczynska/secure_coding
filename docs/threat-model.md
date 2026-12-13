# GroupPay threat model

This model follows the four questions of threat modeling:

1. What are we working on? (system model and data flow diagram)
2. What can go wrong? (assets, attacker goals, STRIDE per boundary crossing)
3. What are we going to do about it? (a response for every threat)
4. Did we do a good job? (validation)

It describes the code as it is built in this repository, not as it is meant to
be. Code references are `file:line` in the current source. Requirement ids
(`R-xx`) refer to [`SECURITY.md`](../SECURITY.md).

## 1. What are we working on?

GroupPay is a FastAPI service. Users register and log in (receiving a JWT),
create groups, add expenses, settle debts between each other and upload
receipts. Data is kept in a SQLite file, receipts in a local `uploads/`
directory. The API calls an internal FX service to convert currencies and, on
settlement, can notify a webhook URL chosen by the caller.

### Data flow diagram

Dashed boxes are trust zones; every arrow that leaves a box crosses a trust
boundary.

```mermaid
flowchart LR
    subgraph Z1["Untrusted: internet"]
        C["API client / browser<br/>(external entity)"]
        W["Webhook receiver<br/>(URL chosen by caller)"]
    end

    subgraph Z2["GroupPay process"]
        API(("FastAPI app<br/>/api/*, /admin/refund"))
    end

    subgraph Z3["Server storage"]
        DB[("SQLite grouppay.db<br/>users, groups, memberships,<br/>expenses, balances")]
        FS[("uploads/<br/>receipt files")]
        LOG[("Application log")]
    end

    subgraph Z4["Internal network"]
        FX["FX service<br/>fx.internal.example"]
    end

    C -->|"F1: credentials, token, amounts,<br/>names, files, webhook URL, report"| API
    API -->|"F2: JSON, receipts, error messages"| C
    API -->|"F3: SQL reads and writes"| DB
    API -->|"F4: write / read file by name,<br/>extract archives"| FS
    API -->|"F5: log lines"| LOG
    API -->|"F6: GET /convert?to=currency"| FX
    FX -->|"F7: exchange rate"| API
    API -->|"F8: POST settlement details"| W

    style Z1 stroke-dasharray: 5 5
    style Z2 stroke-dasharray: 5 5
    style Z3 stroke-dasharray: 5 5
    style Z4 stroke-dasharray: 5 5
```

### Trust boundaries

| Id | Boundary | Flows | Why it is a boundary |
|---|---|---|---|
| TB1 | client ↔ API | F1, F2 | Everything in F1 is attacker-controlled: query parameters, headers, the token, file names and contents, URLs. F2 carries data back out. |
| TB2 | API ↔ database | F3 | The database executes SQL; data from F1 must not become SQL code. |
| TB3 | API ↔ filesystem | F4 | The API writes files using names and archive contents supplied by the caller. |
| TB4 | API ↔ log | F5 | Log readers (operators) must not receive secrets; log entries must not be forgeable. |
| TB5 | API ↔ FX service | F6, F7 | The request URL contains caller input; the response (rate) changes stored amounts. |
| TB6 | API → webhook receiver | F8 | The API sends a request to a destination the caller chooses, from inside the network. |

### Endpoints in scope

| Endpoint | Code | Who can call it today |
|---|---|---|
| `POST /api/register`, `POST /api/login` | `app/routers/auth.py:16`, `:28` | anyone |
| `POST /api/groups`, `GET /api/groups` | `app/routers/groups.py:12`, `:22` | anyone |
| `GET /api/groups/{id}` | `app/routers/groups.py:28` | any logged-in user |
| `POST /api/groups/{id}/expenses` | `app/routers/expenses.py:20` | anyone (token checked but result ignored) |
| `GET /api/groups/{id}/expenses` | `app/routers/expenses.py:49` | any logged-in user |
| `POST /api/groups/{id}/receipt` | `app/routers/expenses.py:55` | anyone |
| `POST /api/groups/{id}/settle` | `app/routers/settlements.py:12` | anyone (token checked but result ignored) |
| `GET /api/groups/{id}/balances` | `app/routers/settlements.py:43` | anyone |
| `POST /api/reports/import` | `app/routers/reporting.py:17` | anyone (token checked but result ignored) |
| `GET /api/receipts/{name}` | `app/routers/reporting.py:25` | anyone |
| `POST /admin/refund` | `app/main.py:41` | anyone |
| `GET /health` | `app/main.py:35` | anyone (intended) |

## 2. What can go wrong?

### Assets

See the asset table in [`SECURITY.md`](../SECURITY.md#assets). The large ones
are balances, credentials, expenses and membership, and the server host itself.

### Attacker goals

| Goal | Example in GroupPay | Asset, property |
|---|---|---|
| Free dinner | Settle a debt on someone else's behalf, or send a negative amount so a debt grows instead of shrinking | Balances, integrity |
| Read someone else's data | Change the group id in the URL to read another group's expenses and balances | Expenses, confidentiality |
| Take over accounts | Forge a token, bypass login, or crack leaked password hashes | Credentials, confidentiality |
| Take over the server | Upload a file outside `uploads/`, or send a payload that runs code | Server host, integrity |
| Pivot into the network | Make the server call internal services through the webhook or FX request | Internal systems, confidentiality |
| Chaos | Fill the disk with huge receipts, flood login, delete or corrupt the ledger | Service, availability |

### Threats (STRIDE per boundary crossing)

S = Spoofing, T = Tampering, R = Repudiation, I = Information disclosure,
D = Denial of service, E = Elevation of privilege.

| Id | Flow | STRIDE | Threat | Code | Response | Req |
|---|---|---|---|---|---|---|
| T-01 | F1 | S, E | Tokens with `alg=none` are accepted: signature checking is switched off for them, so anyone can create a token for any user id. | `app/config.py:10`, `app/security.py:32` | Mitigate | R-01 |
| T-02 | F1 | S, E | The signing secret is the string `"secret"` in a public repository, so anyone can sign valid tokens for any user. | `app/config.py:9` | Mitigate | R-01, R-02 |
| T-03 | F1, F3 | T, I, E | SQL is built with f-strings from request parameters (email, name, payer, description). An attacker can log in without a password, read other tables or change data. | `app/routers/auth.py:19,23,30,34`, `app/routers/groups.py:15,18,31`, `app/routers/expenses.py:40,43,52` | Mitigate | R-15 |
| T-04 | F2 | I | Login returns 404 "user not found" for an unknown email and 401 "bad password" otherwise, so registered emails can be enumerated. Register also echoes "user ... already exists". | `app/routers/auth.py:21,32,38` | Mitigate | R-03 |
| T-05 | F5 | I | Registration logs the plaintext password. Anyone who can read the log gets every password. | `app/routers/auth.py:18` | Mitigate | R-05 |
| T-06 | F3 | I | Passwords are stored as unsalted MD5. If the database leaks, common passwords are cracked within seconds, and equal passwords have equal hashes. | `app/security.py:14` | Mitigate | R-04 |
| T-07 | F1 | D, S | Login has no rate limit, so passwords can be guessed online without limit. | `app/routers/auth.py:28` | Accept | - |
| T-08 | F1, F2 | I | Reading a group, its expenses or its balances does not check membership (balances need no login at all), and the group list shows every group. Changing the id in the URL reveals another group's data. | `app/routers/groups.py:22,30`, `app/routers/expenses.py:51`, `app/routers/settlements.py:43` | Mitigate | R-06, R-09 |
| T-09 | F1, F3 | T, E | Adding an expense calls `current_user` but ignores the result, so an anonymous caller can add expenses to any group and change what its members owe. | `app/routers/expenses.py:30` | Mitigate | R-07 |
| T-10 | F1, F3 | T, E | Settlement ignores the caller's identity and takes `from_user` from the request: anyone can move money from any user to any other user. | `app/routers/settlements.py:21-31` | Mitigate | R-07, R-12 |
| T-11 | F3 | T | Debit and credit are two separate writes. If `to_user` does not exist, the payer is debited and nobody is credited, so money disappears while the response says `settled: true`. | `app/routers/settlements.py:23-31` | Mitigate | R-13 |
| T-12 | F1, F3 | T | Amounts are unchecked floats: negative, zero, huge, NaN or with many decimals. A negative settlement increases a debt; floats also introduce rounding errors in money. | `app/routers/expenses.py:23`, `app/routers/settlements.py:17` | Mitigate | R-11 |
| T-13 | F5 | R | Settlements and expenses are not recorded anywhere, so a user can deny having paid or added something, and changes cannot be traced. | `app/routers/settlements.py:12`, `app/routers/expenses.py:20` | Mitigate | R-14 |
| T-14 | F1, F4 | T, E | The receipt is saved under the client's file name, so `../../somewhere` writes a file outside `uploads/`, possibly overwriting application files. The endpoint has no authentication. | `app/routers/expenses.py:55-60` | Mitigate | R-07, R-18 |
| T-15 | F4 | T, E | `.tar` receipts are extracted with `extractall`, which follows member names such as `../../file` and writes outside `uploads/`. | `app/routers/expenses.py:61-64` | Eliminate | R-19 |
| T-16 | F1, F4 | D | There is no size limit on uploads, so a caller can fill the disk. | `app/routers/expenses.py:59-60` | Mitigate | R-19 |
| T-17 | F2, F4 | I, E | Receipts are served without authentication, from a path built with the requested name (`../` reads other files), and anything that is not `.png` is served as `text/html`, so an uploaded HTML receipt runs script in the victim's browser. | `app/routers/reporting.py:25-32` | Mitigate | R-06, R-20 |
| T-18 | F1 | E | Report import calls `pickle.loads` on the request body. Unpickling attacker data can run arbitrary code on the server. The endpoint does not enforce authentication. | `app/routers/reporting.py:20-21` | Mitigate | R-16 |
| T-19 | F8 | I, E | The webhook URL is chosen by the caller and requested from the server (SSRF): it can target localhost, internal services or cloud metadata, and settlement details are sent to any destination. | `app/routers/settlements.py:33-39` | Mitigate | R-21 |
| T-20 | F6 | T | `currency` is inserted into the FX URL unchecked, so a caller can add parameters or change the path of the request to the internal FX service. | `app/routers/expenses.py:33-34` | Mitigate | R-17 |
| T-21 | F7 | T, D | The exchange rate from the FX service is trusted as is and multiplied into the amount. A wrong or unavailable FX service corrupts stored amounts or breaks expense creation. | `app/routers/expenses.py:35-36` | Transfer | R-11 |
| T-22 | F1 | E | `/admin/refund` is reachable by anyone. It only echoes today, but the name and parameters invite it to be completed without access control. | `app/main.py:40-43` | Eliminate | R-10 |
| T-23 | F2 | I | `debug=True` and the global exception handler return `str(exc)` to the caller, leaking SQL, file paths and internal errors. | `app/main.py:11,29-32` | Mitigate | R-22 |
| T-24 | F1, F2 | I, S | CORS allows every origin together with credentials, so any website can make authenticated requests from a victim's browser and read the responses. | `app/main.py:13-19` | Mitigate | R-23 |
| T-25 | (repository) | I, E | Cloud keys, a backup API key and the DB password are hardcoded in a public repository. Anyone can use them against the systems they belong to. | `app/config.py:4,15-17` | Mitigate | R-02 |
| T-26 | F1, F3 | T, D | Anonymous callers can create unlimited ownerless groups; ownerless groups also make the membership count (and the expense split) wrong. | `app/routers/groups.py:12-19` | Mitigate | R-08 |
| T-27 | F1, F3 | D | General flooding of the API, or locking the SQLite file with many writes, makes the service unavailable. | whole API | Accept | - |

### Responses: why each decision

- **Mitigate** (most threats): the feature is needed, so a control is added at
  the boundary where the input enters: parameter binding for SQL, membership
  checks on every request, input schemas for amounts and currency, server-side
  file names, an allowlist for webhooks, and generic errors.
- **Eliminate T-15 (archive extraction):** receipts are single files; unpacking
  archives is not needed for the use case and is hard to make safe, so archive
  uploads are removed and rejected.
- **Eliminate T-22 (`/admin/refund`):** there is no operator role, and the
  endpoint does nothing useful, so it is removed until a real, access-controlled
  refund feature is designed.
- **Transfer T-21 (FX rate correctness):** the rate itself is the FX provider's
  responsibility (their service level), so that risk is carried by them. On our
  side the converted amount still has to pass the same validation as any amount
  (R-11), and a failed FX call rejects the expense instead of storing a wrong value.
- **Accept T-07 (no login rate limit):** the service is not deployed and has no
  real users. Once passwords use a slow hash (R-04), online guessing is slower and
  offline cracking is much harder. Revisit before any deployment.
- **Accept T-27 (general flooding):** the same reason; protection against flooding
  belongs to the hosting layer (reverse proxy, rate limiting), which does not exist
  yet. Revisit when the app is deployed. Upload size, the one cheap and local
  denial-of-service vector, is still mitigated (T-16).

## 3. What are we going to do about it?

Every mitigation above is tied to a requirement in `SECURITY.md`, and every
requirement names the test that proves it. The pattern for each one is:

```text
Threat:      T-08 a non-member reads group expenses (STRIDE I at TB1)
Requirement: R-06 only members can read a group's data; 401 anonymous, 403 non-member
Mitigation:  membership check on every read of a group-scoped resource
Test:        test_non_member_gets_403
```

The tests listed in `SECURITY.md` are the acceptance criteria: a threat counts
as handled when its test exists and passes in CI.

## 4. Did we do a good job?

- The diagram was built from the routers in `app/`, so it matches the code as
  built, including the endpoints that should not exist.
- Every flow that crosses a trust boundary (F1 to F8) has at least one threat.
- Every threat has a response, and both accepted risks are written down with a
  reason and a condition for revisiting them.
- Every mitigation maps to a testable requirement.
- This model lives in the repository next to the code and has to be updated when
  a feature adds an asset or a boundary, when a new attack class is learned, or
  after an incident.
