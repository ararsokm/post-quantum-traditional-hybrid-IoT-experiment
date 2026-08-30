# Third-party dependencies

This repository uses external dependencies for cryptographic implementations and embedded development. Exact pinned revisions and observed metadata are recorded in `manifest.yml` and dependency documentation in `docs/dependencies/`.

The Zephyr workspace and SDK are external runtime dependencies and are not packaged with this repository. Build configuration references them via environment variables and West package management.

mlkem-native is the preferred provider for target ML-KEM-512 operations when available and verified. Hash verification evidence is maintained in `docs/dependencies/mlkem-native.txt`.

The manifest records liboqs provenance from the source project. No active target role is claimed here; any host-oracle use must be documented by an explicit consumer and validation workflow.

Duplicate cryptographic providers are avoided. Each provider serves a documented purpose: target implementation, host testing, or functional validation.
