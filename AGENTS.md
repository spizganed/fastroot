# Rules for AI agents

Read `CONTRIBUTING.md` and `TESTING.md` first. These rules add to them.

- **Name yourself.** Write your model name and version and your tool in every pull request, issue and commit message ("AI: <model>, <tool>").
- **Never hide a failure.** Do not change or remove a test so that it passes. Do not catch an error and go on. Do not say that something works if you did not run it on a real arm64 phone. If you could not run a test, say so in plain words.
- **Run the tests of your level.** Find the level in `TESTING.md`. Paste the real output, not a summary.
- **Small changes.** One change at a time. No cleanup or formatting of code that you did not need to change.
- **The hook has no libc.** Use the raw calls of `sys.h`. No FP registers (`-mgeneral-regs-only`). Keep big buffers off the stack.
- **Read before you change.** Read `docs/ARCHITECTURE.md` (the parts and the reasons) and `docs/GAPS.md` (the known gaps). Many choices look odd and have a reason there.
- **Docs in the same commit.** A change of a part, a flow or a reason updates `docs/ARCHITECTURE.md`. A fixed bug gets a `compat.sh` check.
- **Ask when unsure.** A question in the issue costs less than a wrong change of the hook.
