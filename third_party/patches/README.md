# Patches

No dependency patch files are distributed in this repository.

The absence of a repository-local patch does not by itself prove that every
external dependency checkout is identical to its upstream revision. Per-
dependency revision, worktree, and modification status are recorded in
`../manifest.yml` and the dependency records under `docs/dependencies/`.
Fields marked `REVIEW_REQUIRED` or `unassessed` must be resolved before making
a stronger provenance claim.
