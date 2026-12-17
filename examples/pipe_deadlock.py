#!/usr/bin/env python3
"""Textbook subprocess.Popen(stdin=PIPE, stdout=PIPE) mutual pipe deadlock.

Run under subreap to watch it diagnose `pipe_mutual_deadlock` and render a
curved two-node deadlock cycle in the offline HTML report:

    subreap --timeout-ms 1000 --kill-orphans --html deadlock.html -- python3 examples/pipe_deadlock.py
"""
import subprocess

# The child echoes stdin -> stdout. Once its stdout pipe buffer fills (64 KiB
# on typical Linux kernels), it blocks writing stdout and stops reading stdin.
# Meanwhile the parent keeps writing stdin without ever draining stdout, so
# both processes block forever on each other's pipe.
proc = subprocess.Popen(
    ["cat"],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    bufsize=0,
)
chunk = b"x" * 65536
for _ in range(64):
    proc.stdin.write(chunk)
proc.stdin.close()
proc.stdout.read()
proc.wait()
