# Lab 2 - Protect `main` and run CI on every PR (Topic A, Task 2)

Evidence for the parts of Task 2 that are done in the GitHub UI rather than in
the repository.

## Lint

The pipeline has a `lint` job that runs only after the `test` job passes
(`needs: test`). It runs `ruff` (Python) and `yamllint` (YAML). Ran
`ruff check . --fix` to clear the auto-fixable issues before turning the gate on.

## Branch protection on `main`

A repository ruleset ("Task 2 - rule for main") is active for `main`
(enforcement set to Active). It requires:

- a pull request before merging;
- the `test` status check to pass before merging;

and it blocks branch deletion and force-pushes. The `lint` job still runs on
every PR (after `test`), but is not a required check, so it reports without
blocking the merge.

## Deliberately failing PR (protection works)

A throwaway branch `ci-failing-demo` adds a test that always fails
(`tests/test_fail_demo.py`) and opens a PR against `main`. The required `test`
check does not pass, so GitHub blocks the merge. The PR is then closed
without merging; this document is the retained record of the attempt.

This demo was run against the initial starter code, before the hardened
workflow was merged, so the starter `ci.yml` fails at startup and the required
checks never report green - which is itself enough for the ruleset to block the
merge.

Demo PR: https://github.com/MajaSmereczynska/secure_coding/pull/3 (closed, not merged)
