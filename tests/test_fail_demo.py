# Intentionally failing test used once to verify that branch protection blocks
# a merge when CI is red. This branch/PR is closed, never merged.
def test_intentional_failure():
    assert False, "intentional CI failure to verify branch protection"
