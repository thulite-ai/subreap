# Changelog

## Unreleased

A full or closed stderr no longer crashes subreap with exit 101 after the command finished. The exit code follows the verdict again, and `--report` and `--evidence` are still written. Before, an older receipt stayed in place.

## 0.2.1 · 2026-12-19

Open the resource timeline to follow a holder and waiter into cleanup. Signal and reap times describe processes. The report cannot tell exactly when a resource was released.
