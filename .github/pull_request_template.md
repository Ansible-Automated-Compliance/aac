<!-- The title becomes a line in the weekly update, so write it for someone who runs AAC:
     feat(scope): what they get  ·  fix(scope): what was wrong  ·  feat!/fix!: when they must act on update -->

## What this changes

<!-- One or two sentences. What is different for someone who runs AAC, or for the next contributor. -->

## Why

<!-- The problem, with a link to the issue if there is one (Fixes #123). -->

## How it was checked

<!-- Say what you ran and what it printed. "Not run" is an acceptable answer; a guess is not. -->

- [ ] `python -m pytest tests scripts integrations ansible/roles collections -q` passes (`make dev` sets this up)
- [ ] `./scripts/validate_playbooks.sh` passes, if a playbook, role or task file changed
- [ ] Ran against a real target or controller: <!-- which, or "no" -->

## Before you ask for review

- [ ] One topic. The branch starts from current `main` and is not stacked on another open pull request.
- [ ] No password, token, key, internal hostname or address anywhere in the change.
- [ ] `CHANGELOG.md` has a line under **Unreleased**, if someone who runs AAC would notice the change.
- [ ] Docs changed with the behaviour they describe.
- [ ] Every commit is signed off (`git commit -s`): see "Sign your work" in `CONTRIBUTING.md`.
- [ ] If this touches a protected path (`policies/`, `.github/workflows/`), say so here. A maintainer adds the approval.

<!-- Used an AI assistant? That is welcome. Say so, and say what you verified yourself. -->
