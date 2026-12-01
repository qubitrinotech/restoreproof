# RestoreProof

RestoreProof is a command-line tool that restores an existing Immich backup into a disposable, isolated stack and verifies the result at the application level. It checks data, relationships, access rules, and selected original bytes instead of treating a healthy container as proof of recovery.

RestoreProof does not create, schedule, or store backups. It does not replace restic, Borg, or another backup backend, and it never performs an automatic in-place restore.

## Status and scope

This repository contains the local synthetic MVP. The accepted proof covers a deterministic Immich fixture, positive and negative restore scenarios, redacted reports, cleanup after success/failure/SIGINT, and reproduction from an independent `git archive HEAD` checkout.

**This is not yet evidence of production readiness or safe handling of real user backups.** Only the pinned synthetic environment below has been accepted. External demand and pilots on independent Immich installations remain unmeasured.

## What the synthetic proof verifies

- An intact synthetic backup produces an overall `PASS` after semantic checks.
- Removing exactly five media files produces `media_links=FAIL`, `missing=5`, and an overall `FAIL`, even when container health is green.
- Changing the album role from `viewer` to `editor` produces an exact ACL failure with expected and observed values.
- `report.json`, `report.md`, and `evidence.json` agree with one another and do not contain the tested secret canaries.
- Source inputs remain unchanged, and disposable resources are removed after success, failure, and a real SIGINT.
- A SIGINT run is reported as explicit `UNKNOWN`, not hidden or converted into a pass.
- A clean checkout receives a new `uv` environment and reproduces the same synthetic proof without importing code from the original working tree.

Container health is necessary lifecycle evidence, but it is never sufficient proof of semantic recovery.

## Pinned support matrix

The MVP supports exactly one reproducible input class:

| Component | Pinned value |
|---|---|
| Platform | `linux/amd64` |
| Immich server | `ghcr.io/immich-app/immich-server:v3.4.2@sha256:fc880c1bf665b4aab1e74c15e56ab871225989cd546536e6b77e771869af06bd` |
| Immich machine learning | `ghcr.io/immich-app/immich-machine-learning:v3.4.2@sha256:739405742a79bd7447227c553bb62ed5491aa36acf00bc667af7f9c93b6fae91`; ML and optional jobs are disabled during the proof |
| Database | PostgreSQL 17.12, VectorChord 1.1.1, pgvector 0.8.7; `ghcr.io/immich-app/postgres:17-vectorchord1.1.1-pgvector0.8.7@sha256:2b8f457726dcb8d5bf079fd1b71d3d11f9633614816ba924c08a6c4c238392cf` |
| Valkey | `docker.io/valkey/valkey:9@sha256:418652cfb58ef879d4978c33553735d7147016032d5aefaa14c828e611eb9dfd` |
| Immich source | Tag `v3.4.2`, commit `b6b4b80df113656bfa4872cab31c7319e89438a9` |

The baseline Compose source is the [official Immich v3.4.2 release asset](https://github.com/immich-app/immich/releases/download/v3.4.2/docker-compose.yml), with SHA-256 `1455e3f474687cb96ecb2eab23a0a7268ac5515b094022c66f3902ceb7f0a564`. The original Compose file is preserved; pinned images and isolation are supplied through an override.

Mutable tags such as `latest` and `release`, other Immich/PostgreSQL versions, and other platforms are outside this proof.

### Supported input boundaries

- A native Immich `.sql.gz` database dump created on the same support matrix through the official Database Dump process.
- Restoration into a completely new database, fresh disposable volumes, and an isolated stack.
- Local users with password authentication; OIDC and LDAP are outside the MVP.
- Immich internal library with Storage Template disabled.
- No external libraries, NAS inputs, symlink paths, physical data-directory restores, custom/tar dumps, or pgvecto.rs inputs.

An incompatible input must stop the run before restore with `input_compatible=FAIL`. Never use production data or an automatic in-place restore with this MVP.

## Synthetic Fixture v1

The deterministic fixture contains no production data:

- an admin/owner and a regular viewer, using reserved `.invalid` addresses;
- eight unique PNG assets named `rp-01.png` through `rp-08.png`;
- one album containing `rp-01.png`, `rp-02.png`, and `rp-03.png`;
- viewer album access and one shared link with downloads allowed and uploads disabled;
- fixed identifiers, names, and timestamps.

The expected observations live in `fixtures/synthetic-immich-v1/recovery-contract.json`. Database dumps and generated media are runtime artifacts and are not committed.

## Requirements and installation

Reference tooling for the accepted environment is Python 3.14.4, `uv`, Docker, and Docker Compose on `linux/amd64`. Docker and Compose versions are observed again by the acceptance preflight; the baseline recorded for the support matrix is Docker 29.8.1 and Compose v5.5.1.

```bash
uv sync --frozen
uv run --frozen --no-sync restoreproof --help
uv run --frozen --no-sync restoreproof --version
```

The package has no runtime Python dependencies outside the standard library. Docker is required for the disposable fixture and restore stacks.

## CLI

### Disposable safety harness

The no-op harness checks input immutability, isolation, redaction, and cleanup without performing an Immich restore:

```text
uv run --frozen --no-sync restoreproof safety-noop \
  --input-root <disposable-input-directory> \
  --output <new-report-directory> \
  --scenario success
```

The scenario must be one of `success`, `failure`, or `sigint`.

### Create the deterministic synthetic fixture

```text
uv run --frozen --no-sync restoreproof fixture-create \
  --contract fixtures/synthetic-immich-v1/recovery-contract.json \
  --output <new-fixture-output-directory>
```

Fixture creation uses Docker and writes runtime artifacts. Use a new disposable output location and inspect the generated manifest before restore.

### Restore and verify

```text
uv run --frozen --no-sync restoreproof restore \
  --contract <recovery-contract.json> \
  --dump <native-immich-backup.sql.gz> \
  --media <media-directory> \
  --output <new-report-directory>
```

The output location must be outside the input trees. RestoreProof copies the inputs into a disposable workspace, observes the source inputs, runs the semantic checks, writes redacted reports, and cleans up through the common lifecycle path.

Use the built-in help for the exact argument list:

```bash
uv run --frozen --no-sync restoreproof safety-noop --help
uv run --frozen --no-sync restoreproof fixture-create --help
uv run --frozen --no-sync restoreproof restore --help
```

## Reports and result semantics

A completed run writes `report.json`, `report.md`, and `evidence.json`. Every required check has an expected value, an observed value or explicit reason, a status, and a non-secret evidence reference.

- All required checks must pass for an overall `PASS`.
- Any failed required check produces an overall `FAIL`.
- Missing mandatory evidence produces `UNKNOWN`, never a fabricated zero or pass.
- Secret canaries must not appear in process output or the three report files.

## Development checks

```bash
uv run --frozen --no-sync ruff format --check .
uv run --frozen --no-sync ruff check .
uv run --frozen --no-sync pytest
```

The real Docker acceptance suites are opt-in and are not run by the default test command:

```bash
RESTOREPROOF_RESTORE_ACCEPTANCE=1 uv run --frozen --no-sync pytest -s -o addopts='' tests/test_restore_docker.py
RESTOREPROOF_MVP_ACCEPTANCE=1 uv run --frozen --no-sync pytest -s -o addopts='' tests/test_independent_docker.py::test_f14_independent_mvp
```

These suites create and destroy Docker resources. The independent MVP test requires at least 12 GiB of available memory and 5 GiB of available disk space, and has an outer backstop of 7200 seconds. Review the tests and use only synthetic inputs.

## Repository scope

This is a minimal public snapshot with independent history. Internal planning documents, research, handoff notes, runtime artifacts, dumps, generated media, raw logs, and secrets are intentionally excluded. No CI pipeline, package release, or version tag is published as part of this snapshot.

## License

Copyright 2026 RestoreProof contributors.

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for the full license text. Third-party images, APIs, and dependencies retain their own licenses.
