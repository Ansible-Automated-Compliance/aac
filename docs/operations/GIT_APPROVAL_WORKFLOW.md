> [!NOTE]
> **Not re-verified (2026-12-15):** the "GitHub Branch Protection" section (the settings applied to `main` on GitHub: required reviews and required status checks) — these are repository settings held by GitHub, not files in this repository. Everything else was checked against the tree on that date.

# Git Approval Workflow for Code Changes

**Last reviewed:** 2026-12-15

## Overview

This approval workflow ensures that changes to critical paths in the repository require proper authorization before being merged.

The rule is a Rego policy, `policies/enforcement/git/approval_policy.rego` (package `corporate.git_approval`), which lives in the shared policy library (the `policies/` submodule). The GitHub Actions workflow `.github/workflows/approval-check.yml` ("Change Approval Check") evaluates it on every pull request to `main`. The governing document is [`docs/CHANGE_GOVERNANCE.md`](../CHANGE_GOVERNANCE.md).

---

## Protected Paths

The following paths require approval for any changes (`protected_paths` in the Rego policy):

- **`policies/`** - OPA Rego compliance policies
- **`.github/workflows/`** - CI/CD workflows
- **`enforcement/git/`** - the approval policy itself, as it sits in the policy library repository

`ansible/`, `opa/` and `aap-integration/` were removed from the set on 2026-09-01: `ansible/` was nearly the whole repository, so the trailer had become reflex, and the other two directories no longer exist.

A path is protected when a changed file name starts with one of these prefixes. In this repository the policy library is a git submodule, so a change of the pinned library commit appears in a pull request as the single path `policies` (no trailing slash), which the prefix `policies/` does not match. Changes to the policy files themselves are made in the policy library repository.

---

## Approval Process

### Method 1: Commit Message Trailer

When a pull request changes a protected path, the head commit of the pull request carries the trailer:

```bash
git add .github/workflows/ansible-validation.yml

git commit -m "ci: check role include targets

Explain what was wrong and why this change is the fix.

Approved-By: <authorized-approver-email>"
```

**Key Requirements:**
- Include `Approved-By: <approver-email>` on a line of its own in the commit message (leading spaces are ignored; text that only mentions the trailer in mid-sentence does not count)
- Approver must be in the authorized approvers list
- The workflow reads the message of the pull request's **head commit** only, so the trailer must be on the latest commit pushed to the branch
- Repository convention (`CLAUDE.md` section 5): keep the trailer within the first 20 lines of the message. The workflow passes the whole message to the policy, so a trailer further down is still found
- The check runs in CI on the pull request. There is no local hook that checks the trailer

### Method 2: Pull Request Approval (GitHub)

1. **Create a branch**:
   ```bash
   git checkout -b fix/update-workflow
   git add .github/workflows/ansible-validation.yml
   git commit -m "ci: update the Ansible validation workflow"
   git push origin fix/update-workflow
   ```

2. **Open Pull Request** on GitHub

3. **Automated checks run**:
   - The approval check workflow identifies protected paths
   - With no valid trailer on the head commit, it comments on the PR listing the affected paths
   - The check fails until the PR has at least one approving review (the workflow passes without a review when the PR author is the account that owns the repository)

4. **Request review** from the other maintainer (`.github/CODEOWNERS`)

5. **Approver reviews and approves**

6. **Merge** once approved and checks pass

Every pull request, protected path or not, also needs the other code owner's review before merge (`CONTRIBUTING.md`, "Two-approver review").

---

## Authorized Approvers

The authorized approvers are the `authorized_approvers` set in `policies/enforcement/git/approval_policy.rego`. Read the set there; it is the only list that is enforced.

Every entry must be a real, deliverable address belonging to someone accountable for the change. The set once held `example.com` placeholder addresses, and because any trailer matching the set is sufficient, those placeholders worked as approval keys until they were removed on 2026-08-29. The policy tests now assert that an `example.com` address is rejected.

### Adding New Approvers

Edit `enforcement/git/approval_policy.rego` in the policy library repository (the path is itself protected), then update the `policies/` pin in this repository:

```rego
authorized_approvers := {
    "<existing-approver-email>",
    "<new-approver-email>",  # Add new approver
}
```

---

## Local Hooks

No local hook checks the approval trailer. The local hooks that exist are:

### 1. Secret Scanning
- `.pre-commit-config.yaml` runs gitleaks (configuration in `.gitleaks.toml`) on every commit
- One-time setup per clone: `pip install pre-commit && pre-commit install`
- Blocks the commit if a secret is found

### 2. Policy Syntax and Accuracy
- `make init-pre-commit` writes a `.git/hooks/pre-commit` that runs `make check-syntax check-accuracy`
- `check-syntax` runs `opa fmt --fail` over the Rego files; `check-accuracy` runs `scripts/check_policy_accuracy.py`
- Blocks the commit if either fails

### 3. Checks that run in CI, not locally
- The approval trailer: `.github/workflows/approval-check.yml`
- YAML and playbook syntax: `.github/workflows/ansible-validation.yml`
- Secrets across the history, weekly: `.github/workflows/security-scan.yml`

---

## Bypassing Approval (Emergency)

`git commit --no-verify` skips the local hooks only. It does not bypass the approval check, which runs in CI on the pull request.

For an emergency, `docs/CHANGE_GOVERNANCE.md` section 6 describes an admin break-glass merge as the exception:

```bash
git commit -m "fix: emergency fix for critical issue

Emergency change approved verbally by the other maintainer.
Ticket: SEC-12345"
```

**Important:** Document the bypass reason and obtain post-hoc approval.

---

## GitHub Branch Protection

Configure branch protection on `main`:

1. Go to: Repository Settings → Branches
2. Add rule for `main`
3. Enable:
   - ☑ Require pull request reviews before merging (1 approval), with review from code owners
   - ☑ Require status checks to pass
     - `Validate Approvals` (job `approval-check`)
     - `Validate Policy Changes` (job `policy-validation`)
   - ☑ Require conversation resolution before merging
   - ☑ Do not allow bypassing the above settings

---

## Testing the Workflow

The policy can be tested without a pull request by evaluating it with `opa eval` (see the next section). The three cases:

### Test 1: Change to Protected Path Without Approval

```json
{"commit_message": "Test change", "changed_files": [".github/workflows/approval-check.yml"]}
```

**Expected**: `"approved": false`, `"requires_approval": true`

### Test 2: Change with Approval

```json
{"commit_message": "Test change\n\nApproved-By: <authorized-approver-email>", "changed_files": [".github/workflows/approval-check.yml"]}
```

**Expected**: `"approved": true`, `"requires_approval": false`

### Test 3: Change to Non-Protected Path

```json
{"commit_message": "Update documentation", "changed_files": ["docs/README.md"]}
```

**Expected**: `"approved": true`, `"requires_approval": false`, without a trailer

The policy's own unit tests cover the same cases:

```bash
opa test policies/enforcement/git/
```

---

## OPA Policy Evaluation

The approval policy can be tested directly:

```bash
# Create test input (use an address from authorized_approvers)
cat > test_input.json <<EOF
{
  "commit_message": "Update workflow\n\nApproved-By: <authorized-approver-email>",
  "changed_files": [".github/workflows/approval-check.yml"]
}
EOF

# Evaluate policy
opa eval -d policies/enforcement/git/ -i test_input.json \
  'data.corporate.git_approval.decision' --format pretty
```

**Expected output:**
```json
{
  "affected_protected_paths": [
    ".github/workflows/approval-check.yml"
  ],
  "approved": true,
  "message": "Check complete",
  "requires_approval": false
}
```

---

## Troubleshooting

### Pre-commit hook not running

```bash
# Check if hook is executable
ls -la .git/hooks/pre-commit

# Make executable
chmod +x .git/hooks/pre-commit

# Test manually
.git/hooks/pre-commit
```

### OPA not available

The approval check does not use an OPA server. The workflow downloads the `opa` binary and runs `opa eval` against the policy file. To reproduce a decision locally, install the OPA CLI (`make install`) and initialise the submodule:

```bash
git submodule update --init --recursive
opa check policies/enforcement/git/
```

### Approval not recognized

Check commit message format:
- The line must start with `Approved-By:` (case-sensitive)
- Email must be in authorized approvers list
- No space before the colon
- The trailer must be on the head commit of the pull request

**Correct:**
```
Approved-By: <authorized-approver-email>
```

**Incorrect:**
```
Approved by: <authorized-approver-email>
approved-by: <authorized-approver-email>
Approved-By : <authorized-approver-email>
```

---

## Integration with AAP

This repository has no deployment workflow. Changes approved via this workflow reach a controller as follows:

1. **Merge to main** through the pull request
2. **AAP project sync** pulls the merged commit from Git into the controller's project
3. **Policy load**: `ansible/playbooks/load_opa_policies.yml` loads the pinned policy library into OPA
4. Job templates then run the merged playbooks

---

## Audit Trail

All approvals are recorded in:

1. **Git commit messages** - Approved-By field
2. **GitHub PR reviews** - Review comments and approvals
3. **GitHub Actions logs** - Approval check results
4. **The `approval-decision` workflow artifact** - the policy decision (`decision.json`) for each run

Query approval history:
```bash
# Find all approved commits
git log --grep="Approved-By:"

# Find commits to protected paths
git log --all -- .github/workflows/
```

---

## Best Practices

1. **Always request approval** for protected path changes
2. **Document reason** for changes in commit message
3. **Test policies** before committing
4. **Review OPA output** to ensure policy works as expected
5. **Keep approvers list** current
6. **Monitor approval patterns** for suspicious activity
7. **Regular audits** of approval workflow compliance

---

## Example Workflow

Complete example of making an approved change:

```bash
# 1. Create a branch
git checkout -b fix/update-policy-validation

# 2. Make changes
vim .github/workflows/policy-validation.yml

# 3. Commit with approval
git add .github/workflows/policy-validation.yml
git commit -m "ci: update the policy validation workflow

- State what was wrong
- State why this change is the fix

Approved-By: <authorized-approver-email>"

# 4. Push and create PR
git push origin fix/update-policy-validation

# 5. Open PR on GitHub, wait for review approval

# 6. Merge once approved and checks pass
```

---

## Questions?

For questions about the approval workflow:
- Maintainers: the code owners listed in `.github/CODEOWNERS`
- Governance: [`docs/CHANGE_GOVERNANCE.md`](../CHANGE_GOVERNANCE.md)
- Repository: https://github.com/ansible-automated-compliance/aac
