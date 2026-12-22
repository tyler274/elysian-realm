# ElyOS Multi-Forge Git Mirroring

**ElyOS** is the short name for the **Elysian-Realm Operating System** stack.
This document defines the canonical hosting policy and multi-forge mirroring
configuration declared in [`mirrors.toml`](../mirrors.toml).

## Canonical Source of Truth

GitHub is the **single canonical origin** for all five ElyOS repositories.
Pull requests, issues, release artifacts, DCO checks, and SSH-signed commits
originate exclusively on GitHub. Downstream forges are read-only mirrors.

| Repository | Canonical GitHub URL | Default Branch | Mirror Targets |
| --- | --- | --- | --- |
| `elysian-realm` | `https://github.com/tyler274/elysian-realm` | `main` | GitLab (`push-ci`), Codeberg, Gitea, GitCode/AtomCode (`pull-or-push`) |
| `Elysia` | `https://github.com/tyler274/Elysia` | `master` | GitLab (`push-ci`), Codeberg, Gitea, GitCode/AtomCode (`pull-or-push`) |
| `PhiLia093` | `https://github.com/tyler274/PhiLia093` | `main` | GitLab (`push-ci`), Codeberg, Gitea, GitCode/AtomCode (`pull-or-push`) |
| `ElyLD` | `https://github.com/tyler274/ElyLD` | `main` | GitLab (`push-ci`), Codeberg, Gitea, GitCode/AtomCode (`pull-or-push`) |
| `ElyMalloc` | `https://github.com/tyler274/ElyMalloc` | `main3` | GitLab (`push-ci`), Codeberg, Gitea, GitCode/AtomCode (`pull-or-push`) |

## Option A: Pull-Mirror Setup (Recommended for Codeberg, Gitea, GitCode)

Pull mirroring requires **zero GitHub secrets** and avoids storing push tokens
in GitHub Actions:

1. Create a new migration/mirror repository on Codeberg, Gitea, or
   GitCode/AtomCode.
2. Select **Mirror** / **Pull mirror** pointing at the canonical GitHub URL
   above (for example, `https://github.com/tyler274/elysian-realm.git`).
3. Leave the mirror read-only and set the periodic sync interval (for example,
   every 1 to 8 hours).
4. Disable duplicate issues/PRs on the mirror and link back to GitHub in the
   mirror description.

## Option B: Push-Mirror Setup via GitHub Actions (`mirror.yml`)

Each repository carries a hardened `.github/workflows/mirror.yml` workflow
triggered on pushes to its default branch, tag pushes, and manual
`workflow_dispatch`.

To activate push mirroring for a target forge, configure **both** the repository
variable (HTTPS clone URL) and repository secret (least-privilege push token):

| Forge | Repository Variable | Repository Secret | Username |
| --- | --- | --- | --- |
| GitLab | `MIRROR_GITLAB_URL` | `MIRROR_GITLAB_TOKEN` | `oauth2` |
| Codeberg | `MIRROR_CODEBERG_URL` | `MIRROR_CODEBERG_TOKEN` | `token` |
| Gitea | `MIRROR_GITEA_URL` | `MIRROR_GITEA_TOKEN` | `token` |
| GitCode / AtomCode | `MIRROR_GITCODE_URL` | `MIRROR_GITCODE_TOKEN` | `oauth2` |

### Security Guarantees

- Actions are pinned to verified 40-character commit SHAs.
- Workflow permissions are restricted to `contents: read` with
  `persist-credentials: false` and `fetch-depth: 0`.
- All variables and secrets are passed strictly through `env:` (no `${{ }}`
  interpolation inside `run:` scripts).
- Shell tracing is disabled (`set +x`). Credentials are supplied through an
  ephemeral `chmod 0700` `GIT_ASKPASS` helper inside a temporary directory
  removed unconditionally on `EXIT`.
- Every configured target URL must start with `https://` and contain no newline
  characters.
- Unconfigured forges (missing URL or token) are skipped cleanly so CI remains
  green before downstream mirrors are provisioned.
- Each run pushes only `refs/heads/<default_branch>` and `refs/tags/*` with
  `--prune`.
