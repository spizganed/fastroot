# Contributing

sidepod breaks easily. A single wrong line in the hook can break every program of a Linux system, or corrupt files in a way that nobody sees at once.
So the rules here are strict. A pull request or an issue that does not follow them is closed with no review.

sidepod is developed in [mtty](https://github.com/spizganed/mtty), in the folder `packages/sidepod`. The repo `sidepod` is a read-only mirror. Open pull requests and issues at mtty.

## Tell us which AI you used

Each pull request and each issue must say which AI model wrote or changed any part of it, or say "no AI".
Give the model name and version (for example "Claude Opus 5.5" or "GPT-6"), and the tool you ran it in (for example Claude Code, Codex, Cursor).

Why: AI models differ a lot in how many mistakes they make. Small and cheap models make many more mistakes, and they often hide them without knowing it: a test that they change until it passes, an error that they catch and ignore, a claim that something works when it was never run.
In this code, such a mistake is very expensive. When we know the model, we know how deep the review must go.

- A change made mainly with a small or cheap model gets the full Level 2 tests (`TESTING.md`) and a line-by-line review, whatever its size. We can close it if the review costs more than the change gives.
- A change made with a frontier model still needs every test of its level. The model does not replace the tests.
- You are responsible for every line, whoever wrote it. Read and understand all of it before you open the pull request.
- Do not hide AI use. A pull request with AI use that it did not declare is closed, and later ones of its author too.

## Pull requests

1. **Open an issue first** for anything bigger than a small bug fix. Agree on the way before you write the code.
2. **One change for each pull request.** No formatting changes, renames or cleanups of other code in the same pull request.
3. **Keep it small.** A risky change (`TESTING.md`, Level 2) of more than about 200 lines must be split.
4. **Run the tests of your level** on a real arm64 phone and paste the results into the pull request: the phone, the Android version, the distribution, the sidepod commit, the whole `compat.sh` output, and the output of your real work.
5. **Say what can break.** Name the system calls and the programs that your change can reach, and why they still work.
6. **Update the docs** in the same pull request: `docs/ARCHITECTURE.md` for a change of a part or a flow, `docs/GAPS.md` for a gap that you close or find, a `compat.sh` check for a bug that you fix.
7. **Explain each change of behavior** in the commit message: what the code did, what it does now.

We do not merge:
- a change that is tested only on a PC, in qemu or in an emulator;
- a change of the hook with no `compat.sh` result;
- a test that was changed or removed so that it passes;
- a catch of an error that hides it (an error that you ignore must have a comment that says why).

## Issues

A bug report must have:
- the phone model and the Android version;
- how you run sidepod: the mtty app (its version) or Termux with proot-distro (both versions);
- the distribution and its version, and the sidepod commit or release;
- the exact command, what you expected and what happened;
- the same command under proot: does it fail there too?
- the output of `POD_ERRS=<file>` (and `POD_TRACE=<file>` if you can);
- which AI wrote any part of the report, or "no AI".

`POD_ERRS` and `POD_TRACE` take a path of the phone, not of the Linux system ([environment variables](docs/ARCHITECTURE.md#environment-variables)).
A report with no phone, no command or no proot result is closed.

## Style

- No libc in the hook: raw system calls through `sys.h` only. The hook runs inside libc calls.
- No FP registers in the hook (`-mgeneral-regs-only`), and no `x28` (`-ffixed-x28`).
- Keep big buffers off the stack. The hook has a small stack of its own, and sometimes only the stack of the caller.
- Comments and docs in short, plain English: one idea in each sentence, present tense, active voice.

## License

By contributing, you agree that your contribution is under the Apache License 2.0 (`LICENSE`).
