# Benchmarks

fastroot against proot, on the same Linux system of the mtty Dev app, through `adb run-as`. 28 tasks: file work (tree, find,
du, unpack, rm, rg), packages (dpkg, npm ci), program starts (true, python3, node, agent CLIs), git, Firefox, ffmpeg (control),
and builds in C, C++, Rust, Go, Java, TypeScript, Python, C# and Kotlin/Android. No task uses the network.

1. `bash bench/bench.sh setup` once (network; tools and sources at fixed versions). Only the Gradle step is heavy.
2. `bash bench/bench.sh [-n 3] [-m proot,fastroot] [task...]`: a Markdown table, the median of each task. Raw times go to `bench/results/`.
3. `-s libfastroot.so` tests a new build of the shim without an app build.

Run it only when the phone is free: the builds use all cores, and Gradle uses up to 1 GB.
`python3 bench/merge.py 'bench/results/*.tsv'` joins several runs into one table.

## Results (clean run, 2026-11-07)

Nothing Phone 3a, mtty Dev app, Ubuntu 26.04, fastroot at the commit `e3e0f0b`. The median of 5 runs for each task, run in 2 hours with the
screen off and no other work on the phone. Raw runs and conditions: `bench/data/2026-11-07-clean.tsv`.
The Gradle build (`kotlin-android`) did not finish: the phone got hot and the run stopped after 2 proot runs (419 s and 470 s).
The earlier preliminary run (2026-11-06, a video played) had it at 487 s for proot and 471 s for fastroot, about 1.0x.

| Task | proot | fastroot | Speed-up |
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
- **File work is where fastroot wins** (find 86x, du 67x, tree 21x, rg 15x, git 4 to 8x, dpkg 6x): proot stops at each file call.
- **Compilers hide the gain** (C, C++, Rust, the Gradle build, about 1.0x to 1.4x): their time is the CPU, not the file calls.
- **Starting programs is the weak point**: `/bin/true` 200 times 1.2x, an agent CLI start 1.1x, `node` 1.4x. The launcher and
  the patch of each new program cost time on every `exec`. This is the first speed target.
- **Firefox needs two settings.** Android's SELinux denies reopening a memfd through `/proc/self/fd`, so Firefox 157 and later crash their
  content processes with "Shared memory PlatformHandle is not safe to map" (proot and fastroot alike). With `MOZ_SHM_NO_SEALS=1` and the
  `MOZ_DISABLE_*_SANDBOX` variables, the headless screenshot works: proot 3.6 s, fastroot 1.6 s. The benchmark sets them; the desktop does too.

### Program starts with the shared images (2026-12-22)

Nothing Phone 3a, the test launcher (`FR_VIA`, `setarch -R`), one fast core, old and new in turns, the median of 5 batches. The table above is older than this change.

| Program | before | after |
|---|---:|---:|
| /bin/true | 2.9 ms | 1.15 ms |
| git --version | 4.0 ms | 2.8 ms |
| python3 -c pass | 23.3 ms | 22.4 ms |
| node -e 0 | 32.9 ms | 31.2 ms |

A static program with no libc takes 0.3 ms: that is the floor of `execve` and the launcher.

## Borrowed tests

- `ltp-paths.sh`: builds the LTP tests of 43 path calls in the Linux system and runs them (about 200 tests, 20 min on the phone). Run it with the shim under test (`FR_SHIM`, `FR_VIA`). docs/GAPS.md item 2 lists the results that stay.
