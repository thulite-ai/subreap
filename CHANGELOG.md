# Changelog

## Unreleased

A full or closed stderr no longer crashes subreap with exit 101 after the command finished. The exit code follows the verdict again, and `--report` and `--evidence` are still written. Before, an older receipt stayed in place.

The HTML report keeps its process and wait diagrams at a readable size on phones, where they scroll sideways. Each process shows its outcome beside its name. Signs such as `->` and `!=` appear as typed.

The summary line and the timeline count in plain words, such as `killed 2 processes` and `0 survivors`. A script that matches the older `survivor(s)` text needs the new words, or the JSON report, whose fields are unchanged.

## 0.2.1 · 2026-12-19

Open the resource timeline to follow a holder and waiter into cleanup. Signal and reap times describe processes. The report cannot tell exactly when a resource was released.
