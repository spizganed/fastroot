# Benchmarks

sidepod against proot, on the same Linux system. 28 tasks: file work (tree, find, du, untar, rm, rg), packages (dpkg, npm ci), program starts (true, python3, node, agent CLIs), git, Firefox, ffmpeg (control), and builds in C, C++, Rust, Go, Java, TypeScript, Python, C# and Kotlin/Android. No timed task uses the network.

## The night comparison

`bash bench/night.sh` does the whole comparison with no question: a pre-check of the phone, software (install, start, one real thing), `compat.sh`, and the timed tasks, each under proot and under sidepod. It runs on the phone, detached, with the screen off, ends by itself (`HOURS=6`) and goes on where a stopped run ended. `bash bench/night.sh fetch` writes `results/night/report.md`. The other commands are at the top of the script.

- **Build:** `sidepod-launch` and `libsidepod.so` of this folder's parent (`make`), or `BUILD=<folder>`.
- **proot:** the package of Termux at a pinned version and SHA-256 (`get-proot.sh`), with the flags of `proot-distro login`. It gets none of the binds of Android and Termux folders: fewer binds is faster for proot.
- **The Linux systems:** two, from one Ubuntu base tarball with a pinned SHA-256, unpacked by the tar of Android. Each engine then makes the hard links of the tarball itself and installs its own software, so neither runs on files that the other shaped: the hard link emulations of the two do not read each other.
- **Order:** proot, sidepod, sidepod, proot. It waits while the phone is hot. A run during which the phone slept is left out.
- **Not measured:** the seccomp filter of an app. The programs run as `adb run-as` starts them, which has none.

## Run single tasks

It runs in a debug build of an app with the folders of mtty (default: `com.spizganed.mtty.dev`), through `adb run-as`.

1. `bash bench/bench.sh setup` once, on an Ubuntu 26.04 system. It uses the network and installs the software and sources at fixed versions (`setup.sh`).
2. `bash bench/bench.sh [-n 3] [-m proot,sidepod] [-b <folder of a build>] [task...]` prints a Markdown table with the median of each task. Raw times go to `bench/results/`.

- Both modes here use one system, so hard links that one engine made look like symbolic links to the other. For a fair comparison use `night.sh`.
- Run it only when the phone is free: the builds use all cores.
- `python3 bench/merge.py 'bench/results/*.tsv'` joins several runs into one table.

## Results of 2026-11-07

Nothing Phone (3a), Ubuntu 26.04, sidepod at the commit `e3e0f0b`: **before release 0.1.0**. The raw data has its old name, fastroot. Later versions start programs faster (below) and have a faster path for `open` and `stat`; the table does not show that.
The median of 5 runs for each task, with the screen off and no other work on the phone. Raw runs: [2026-11-07-clean.tsv](data/2026-11-07-clean.tsv).
The Gradle build (`kotlin-android`, no longer a task) did not finish: the phone got hot. In a run of the day before, with a video playing, it was about equal (487 s and 471 s).

| Task | proot | sidepod | Speed-up |
|---|---:|---:|---:|
| tree | 136.4 s | 6.4 s | 21.3x |
| find | 91.8 s | 1.1 s | 85.9x |
| du | 73.2 s | 1.1 s | 66.9x |
| untar | 126 ms | 49 ms | 2.6x |
| rm | 108 ms | 59 ms | 1.8x |
| rg | 3.0 s | 210 ms | 14.5x |
| dpkg | 37.5 s | 6.5 s | 5.8x |
| npm-ci | 8.9 s | 3.4 s | 2.6x |
| true-200 | 2.4 s | 2.0 s | 1.2x |
| python-20 | 2.5 s | 1.1 s | 2.4x |
| node-20 | 4.7 s | 3.3 s | 1.4x |
| agent-cli | 2.2 s | 2.0 s | 1.1x |
| git-clone | 3.1 s | 734 ms | 4.3x |
| git-status | 1.2 s | 240 ms | 4.9x |
| git-checkout | 1.5 s | 185 ms | 8.2x |
| git-log | 2.8 s | 719 ms | 3.9x |
| firefox | 3.7 s | 1.6 s | 2.3x |
| ffmpeg | 2.1 s | 1.5 s | 1.3x |
| c-lua | 5.9 s | 3.9 s | 1.5x |
| c-sqlite | 178.6 s | 154.6 s | 1.2x |
| cpp-fmt | 173.1 s | 175.7 s | 1.0x |
| rust-ripgrep | 83.1 s | 79.4 s | 1.0x |
| go-fzf | 27.6 s | 13.3 s | 2.1x |
| java-commons-lang | 11.3 s | 8.8 s | 1.3x |
| ts-vite | 9.3 s | 6.2 s | 1.5x |
| python-pyyaml | 9.5 s | 4.7 s | 2.0x |
| csharp-dotnet | 11.9 s | 3.1 s | 3.9x |
| kotlin-android | not finished | not run |  |

How to read it:

- **File work is where sidepod wins** (find 86x, du 67x, tree 21x, rg 15x, git 4 to 8x, dpkg 6x): proot stops at each file call. Small unpacks and deletes win less (about 2x).
- **Compilers hide the gain** (C, C++, Rust: 1.0x to 1.5x): their time is the CPU, not the file calls.
- **Program starts gain little** (1.1x to 2.4x): each `exec` needs the launcher and the patch.
- **Firefox needs `MOZ_SHM_NO_SEALS=1`** and the `MOZ_DISABLE_*_SANDBOX` variables, under proot and sidepod ([why](../docs/GAPS.md#limits-of-android)). The benchmark sets them.

## Program starts, 2026-12-22

The [shared images](../docs/ARCHITECTURE.md#the-patch-cache) of release 0.2.0, against the version before them. Nothing Phone (3a), the test launcher (`POD_VIA`, `setarch -R`), one fast core, the median of 5 batches.

| Program | before | after |
|---|---:|---:|
| /bin/true | 2.9 ms | 1.15 ms |
| git --version | 4.0 ms | 2.8 ms |
| python3 -c pass | 23.3 ms | 22.4 ms |
| node -e 0 | 32.9 ms | 31.2 ms |

A static program with no libc takes 0.3 ms: that is the floor of `execve` and the launcher.

## Other tests in this folder

| File | What it does |
| --- | --- |
| `suspects.py`, `errs.py` | The hunt for gaps ([docs/GAPS.md](../docs/GAPS.md#how-to-find-gaps)) |
| `ltp-paths.sh` | Builds the LTP tests of 43 path calls in the Linux system and runs them (about 200 tests, 20 minutes). [Results](../docs/GAPS.md#borrowed-test-suites) |
| `guard-test.py`, `sysv-test.py` | The guard and SysV IPC; `compat.sh` runs them |
