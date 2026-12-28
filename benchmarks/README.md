# Standalone core benchmark

Use the [native workstation recheck](#native-sqlite-and-findings-browser-recheck) to measure the application on the available machine. The constrained profile below records an earlier comparison.

Measured on an Intel Core i5-10210U with eight logical CPUs, approximately 11.5 GiB RAM and an ext4 workspace. The unconfined profile ran on the workstation. The constrained profile used Docker cgroup v2 with a two-CPU quota, CPU affinity to CPUs 0 and 1, a 4 GiB hard memory limit and swap disabled. Both used the same optimized Rust 1.100.1 binary and SSD-backed synthetic snapshots. The constrained runtime reported a weak glibc version warning, then ran all workloads successfully.

The workload reads and validates a native snapshot, creates and populates SQLite, reloads the snapshot, runs assessment, builds the graph, traces a known path and saves the assessment. Each run checks counts and path length against the synthetic construction. Times are medians of three runs per profile and size. RSS is the maximum process high-water mark across the three runs. Timings include workspace creation. Storage size is measured before closing SQLite and includes journal files. File caches were warm.

| Profile | Identities | Relationships | Input MiB | Total ms | SQLite import ms | Assessment ms | Peak RSS MiB | Workspace MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 CPU / 4 GiB | 700 | 600 | 0.21 | 110 | 23 | 3 | 10.8 | 1.09 |
| 2 CPU / 4 GiB | 7,000 | 6,000 | 2.08 | 344 | 153 | 23 | 32.0 | 11.68 |
| 2 CPU / 4 GiB | 35,000 | 30,000 | 10.39 | 1,580 | 807 | 148 | 117.2 | 57.36 |
| 2 CPU / 4 GiB | 98,000 | 84,000 | 29.09 | 5,368 | 2,869 | 511 | 287.7 | 161.87 |
| Workstation | 700 | 600 | 0.21 | 107 | 27 | 3 | 10.2 | 1.09 |
| Workstation | 7,000 | 6,000 | 2.08 | 369 | 164 | 26 | 31.9 | 11.68 |
| Workstation | 35,000 | 30,000 | 10.39 | 1,517 | 844 | 158 | 115.8 | 57.36 |
| Workstation | 98,000 | 84,000 | 29.09 | 4,741 | 2,545 | 508 | 288.3 | 161.87 |

The generator repeats small cohorts. High-fanout or highly connected identity graphs, API concurrency, browser rendering, PDF export, and PostgreSQL require additional measurements. The workstation profile used the same laptop. An enterprise host and workload have yet to be measured.

## Reproduce

Use a workspace on the storage device under test. Compile the benchmark before measuring so compilation does not affect runtime metrics.

```sh
qa_dir=$(mktemp -d "$PWD/adpath-benchmark.XXXXXX")
python3 scripts/generate-synthetic.py --cohorts 1000 --output "$qa_dir/input.json"
cargo test --locked --release --test benchmark_core --no-run --message-format=json > "$qa_dir/build.jsonl"
bench_exe=$(python3 -c 'import json,sys; print(next(entry["executable"] for entry in map(json.loads,sys.stdin) if entry.get("target",{}).get("name")=="benchmark_core" and entry.get("executable")))' < "$qa_dir/build.jsonl")
ADPATH_BENCHMARK_INPUT="$qa_dir/input.json" ADPATH_BENCHMARK_COHORTS=1000 TMPDIR="$qa_dir" \
  python3 benchmarks/measure.py --stdout "$qa_dir/host.log" -- "$bench_exe" --ignored --exact measure_core --nocapture
```

For the constrained run, use a Linux container image compatible with the benchmark binary's system libraries and confirm the cgroup limits in its output.

```sh
docker run --rm --network none --read-only --cpus 2 --cpuset-cpus 0,1 \
  --memory 4g --memory-swap 4g --user "$(id -u):$(id -g)" \
  --mount "type=bind,source=$bench_exe,target=/qa-bench,readonly" \
  --mount "type=bind,source=$qa_dir,target=/qa-data" \
  --env ADPATH_BENCHMARK_INPUT=/qa-data/input.json --env ADPATH_BENCHMARK_COHORTS=1000 \
  --env TMPDIR=/qa-data debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c \
  sh -ec 'cat /sys/fs/cgroup/cpu.max /sys/fs/cgroup/cpuset.cpus.effective /sys/fs/cgroup/memory.max /sys/fs/cgroup/memory.swap.max; exec /qa-bench --ignored --exact measure_core --nocapture'
```

## Standalone startup and local HTTP

The Linux release executable from the verified Compose image was measured on the same laptop, on logical CPU 2. It listened on loopback with one worker and served the small NexusCorp fixture through SQLite. Three runs observed a median startup of 55.9 ms and a maximum idle RSS of 9,464 KiB (9.24 MiB). Startup uses a 50 ms polling interval, so the result includes the time to observe the startup announcement. Requests were made serially on new loopback HTTP connections.

| Operation | Measured requests | Median ms | Maximum ms |
| --- | ---: | ---: | ---: |
| Graph neighborhood | 3 | 2.85 | 3.41 |
| Recorded access trace | 3 | 3.53 | 4.53 |
| Analysis create and retrieve | 6 | 2.84 | 6.29 |
| Saved report data | 3 | 2.37 | 3.22 |
| Snapshot comparison | 3 | 3.50 | 4.14 |

Use `scripts/verify-standalone.py /path/to/adpath --measurements /path/to/new.json`. These are local, small-workload observations. Report rendering and enterprise concurrency remain open measurement areas.

## Native SQLite and findings browser recheck

The optimized integrated build at `b450d08` was measured on the same i5-10210U workstation with 8 logical CPUs and 11.5 GiB of RAM. The runner applied no CPU or memory caps. The figures below describe individual runs on generated data.

| Synthetic workload | 7,000 identities | 98,000 identities |
| --- | ---: | ---: |
| Relationships / findings | 6,000 / 4,000 | 84,000 / 56,000 |
| Native import | 0.37 s / 18 MiB RSS | 4.66 s / 103 MiB RSS |
| Native assessment and save | 0.18 s / 33 MiB RSS | 1.37 s / 289 MiB RSS |
| SQLite file after shutdown | 5.84 MiB | 81.69 MiB |
| Idle HTTP server RSS | 10.5 MiB | 10.9 MiB |
| HTTP server peak RSS through browser workflow | 25 MiB | 123.5 MiB |
| Saved assessment response decoded by the browser | 3.32 MiB | 46.48 MiB |
| Dashboard after sign-in | 231 ms | 1,098 ms |
| Advance one 50-row findings page | 73 ms | 58 ms |
| Chromium memory before sign-in | 394 MiB PSS | 388 MiB PSS |
| Largest Chromium memory sample in tested flow | 481 MiB PSS | 578 MiB PSS |

RSS is the OS-reported resident size, with the process high-water mark used for the native commands and the active server. Chromium PSS includes the whole measured browser process tree and allocates shared memory proportionally. Browser timings include automation overhead. The browser checked dashboard rendering, the next 50 findings, filtering and an identity neighborhood. Findings paging kept the number of DOM rows bounded. The assessment endpoint still transferred the full 46.48 MiB JSON in the larger run. The bounded assessment projection contract tracks smaller responses for dashboard and findings reads. [API contract](../docs/contracts/API_CONTRACT.md)

The account-enabled integration build at `bc9cef7` repeated both workloads in SQLite standalone mode. At 7,000 identities, assessment and save took 0.19 s and peaked at 35 MiB RSS. At 98,000 identities, it took 4.66 s and peaked at 290 MiB RSS. Chromium reached a sampled 470 MiB and 573 MiB PSS, respectively. The large assessment response again decoded to 46.48 MiB. CLI timings include database open and save. The large repeat logged a slow SQLite WAL initialization, so the two elapsed samples do not establish an engine regression.

Run from a checkout with the embedded web build and frontend dependencies. The database and fixture files are created in a temporary directory next to the output, so select the desired storage device by choosing the output path.

```sh
ADPATH_BROWSER_EXECUTABLE=/usr/bin/chromium \
  python3 benchmarks/measure-workstation.py target/release/adpath --output /path/to/workstation-results.json
```

For a build with frontend projection support, add `--projections` to the same command. The runner checks severity filter reset and verifies that browsing does not fetch the complete run. It records decoded assessment bytes by stage using Chromium resource timings. The final stage explicitly opens a technical report and checks the JSON download contains every finding from the selected run. Report preparation and export memory are sampled separately from interactive browsing.

The comparison repeats the two uncapped workloads on the same workstation. The pre-projection `cdb75e7` production binary transferred 3,481,446 dashboard assessment bytes for 7,000 identities and 48,734,455 bytes for 98,000 identities. The largest Chromium PSS samples through graph exploration were 481.5 and 576.3 MiB.

### Projected browser results

A disposable release build combined platform `3f7f04c` with frontend `68ed394`. It used the same fixture sizes and default SQLite server profile as the legacy recheck. Decoded bytes include the latest summary, top findings, and review status counts on the dashboard. Chromium PSS includes the browser process tree, with the largest sample through graph exploration shown separately from deliberate report export. Each figure is a single workstation observation.

| Identities | Legacy dashboard bytes | Projected dashboard bytes | Dashboard elapsed, legacy / projected | Browsing PSS, legacy / projected | JSON findings |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 7,000 | 3,481,446 | 5,264 | 384 / 153 ms | 481.5 / 468.9 MiB | 4,000 |
| 98,000 | 48,734,455 | 5,275 | 915 / 163 ms | 576.3 / 470.1 MiB | 56,000 |

The technical preview and JSON download took 3.2 s on the smaller run and 45.7 s on the larger run. The largest browser memory sample during the 98,000-identity export was 6.26 GiB PSS.

The exact integration release at `c3bb1b4` repeated both projected dashboard byte counts. The dashboards took 217 ms at 7,000 identities and 247 ms at 98,000 identities. The largest browsing samples were 474.2 MiB and 360.5 MiB PSS, respectively. Both complete JSON exports passed. The larger technical preview and export took 52.4 seconds and reached a sampled 6.32 GiB Chromium PSS.

### Bounded preview and direct export

With integration `7e5567e`, use `--bounded-preview` to sample the 50-finding technical preview and complete JSON download as separate stages. The 98,000-identity preview took 249 ms and sampled 479 MiB Chromium PSS. The direct download contained all 56,000 findings. It took 2.46 seconds and sampled 530 MiB.

## PostgreSQL two-worker sample

Integrated `3502a77` ran natively in account mode with a disposable PostgreSQL 17.11 container on the same eight-logical-CPU i5-10210U workstation. The runner applied no CPU or memory caps. Two projects each imported the same synthetic 14,000-identity, 12,000-relationship snapshot. A two-worker server picked up the queued jobs at startup. Each saved assessment contained 8,000 findings.

Both jobs were observed running in the same polling round in both unmodified samples. All jobs succeeded within 1.62 seconds of server launch, including startup and polling. The ADPath server peak RSS through job completion was 90.1–91.8 MiB. The database occupied 61.0–62.3 MB after the runs. These are local observations on a repeated-cohort fixture.

CLI import timings include opening the database and persisting staged rows. The first import took 1.25–1.64 seconds and the identical second import in the other project took 15.91–16.25 seconds. A comparison with the source-built `04f1d36` executable showed the same pattern. With migration 0011, two equivalent PostgreSQL 17.11 runs measured 1.186–1.328 seconds for the first import and 1.207–1.359 seconds for the second. Both projects retained their expected records and saved analyses.

```sh
qa_output=$(mktemp -d)
python3 benchmarks/measure-postgres-two-workers.py target/release/adpath \
  --source "$(git rev-parse HEAD)" \
  --output "$qa_output/postgres-two-workers.json"
```
