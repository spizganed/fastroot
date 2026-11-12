<!-- A pull request that leaves out a section is closed with no review. Read CONTRIBUTING.md and TESTING.md. -->

## What and why

<!-- One change. The issue it solves: #... -->

## AI use

<!-- Required. The model name and version and the tool, for example "Claude Opus 5.5, Claude Code". Or "no AI". -->
- Model:
- Tool:
- Parts that the AI wrote:

## Test level

<!-- Level 1, 2 or 3 (TESTING.md). A change of stub.S, patch.c, launch.c, execve, paths, links or /proc is Level 2. -->
Level:

## Test results

<!-- Real arm64 phone only. Paste the whole output, not a summary. -->
- Phone and Android version:
- Runs in: MeowTTY app / Termux with proot-distro
- Distribution(s):
- fastroot commit:

<details><summary>compat.sh before and after</summary>

```
```
</details>

<details><summary>Real work and edge cases (Level 2 and 3)</summary>

```
```
</details>

## What can break

<!-- The system calls and programs that this change can reach, and why they still work. -->

## Checklist

- [ ] I read and understand every line of this change.
- [ ] No test was changed or removed to make it pass.
- [ ] Docs updated (docs/ARCHITECTURE.md, docs/GAPS.md, a compat.sh check for a fixed bug).
