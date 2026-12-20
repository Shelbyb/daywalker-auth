# Contributing

## Who may contribute

This repository is maintained by its owner. No AI tool, assistant or agent may be listed as an author, co-author or contributor on any commit, pull request or release note. CI rejects commits that do.

## Branches and merges

- Every new branch starts from an up-to-date `main`: check out `main`, pull it, then create the branch. Never branch from another feature branch or from a stale local `main`.
- Nobody commits directly to `main`, including the owner. `main` is changed only through a pull request.
- Each pull request needs one approval. The owner may merge their own pull request as a bypass, but the review requirement still applies to everyone else and direct pushes stay blocked.
- Force pushes and branch deletion of `main` are not allowed.
- The `test` and `Contributors policy` checks must pass before merge.

## Local setup

```bash
git config core.hooksPath .githooks
```

This enables the `commit-msg` hook, which rejects AI co-author lines before they reach the repository.

## Dependency updates

Dependabot opens two kinds of pull requests, each grouped:

- `minor-and-patch`: safe, in-range updates.
- `major`: breaking updates, reviewed on their own.

Run `npm run typecheck` and `npm run build` before merging an update.
