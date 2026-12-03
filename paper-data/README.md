# Measurement data

This folder contains the data behind the figures and tables of our paper on pqcli 0.1.0.
You do not need it to use pqcli.

## What is where

| Folder | Content | Used in the paper for |
|--------|---------|-----------------------|
| `warm/` | 3 runs: pqcli operations inside one running Java process | warm performance figures, JVM warm-up, artefact sizes |
| `cold/` | 3 runs: a new pqcli process for every measurement | start-up cost, memory use, cold performance figures |
| `native/` | 3 runs: the corresponding OpenSSL 3.5.6 commands | OpenSSL performance and memory figures |
| `interop/` | 1 run: 67 tests between pqcli and OpenSSL | interoperability results |
| `recheck/` | additional check of 13 self-signed certificates from `interop/` | interoperability results |

Every performance run has the same structure:

- `metadata.json`: machine, software versions and settings
- `measured_iterations*.csv`: one row per measurement; **start here**
- other CSV files: sizes, start-up times and summaries
- `raw-logs.tar.gz`: the output of every single command, only needed to check details

## Recalculating the figures

The paper reports the median over all three runs of a suite, and the interquartile range as a
percentage of the median.

| Suite | Time column | Rows |
|-------|-------------|------|
| `warm/` | `elapsed_ms` | `iter_index` 50 to 99 only, because Java is still warming up before |
| `cold/` | `cli_wall_time_ms` | all |
| `native/` | `python_wall_time_ms` | all |

`algo_tag` is the algorithm. `operation` (in `native/`: `pqcli_equivalent_operation`) is the
column of the paper's tables:

| Paper | Operation |
|-------|-----------|
| Key gen. / CSR / Cert. | `keygen` / `csr` / `cert` |
| Issue | `sign-leaf` |
| Verify | `verify-dynamic` (in `native/`: `verify-issued`) |
| 3-tier | `workflow-3tier` |

- **Artefact sizes:** `warm/*/industrial/sizing_measurements.csv`, columns ending in `_der_bytes`.
- **Start-up cost:** `cold/*/macro/startup_summary.csv`, mean of the `_median` columns over the
  rows with `is_workflow_step` = 0 and a value for `command_body_ms`.
- **Memory:** `peak_rss_kb` in `cold/` and `native/`, mean over the six classical and pure
  post-quantum algorithms and the operations both tools share.

`summary.csv` covers all 100 iterations of a single run. Its warm values therefore differ from
those in the paper.

## Raw logs

```bash
cd paper-data/cold/20260521_092710
tar xzf raw-logs.tar.gz
```

A cold run unpacks to about 88,000 small files (about 400 MB).

## Interoperability tests

```bash
tar xzf paper-data/interop/interop_once_20260602_145044.tar.gz
```

Unpack on Linux or macOS; some file names contain `:`, which Windows does not allow.
`report.txt` lists all tests in the same eight groups as the paper, `commands.txt` all commands.
The labels in the report (such as `PASS_BOTH`) are coarser than the classification in the paper;
the appendix of the paper explains how they relate.

## Re-check of self-signed certificates

By default, `openssl verify` does not check the signature of a self-signed certificate that is
also the trust anchor. We therefore checked 13 certificates again with the option
`-check_ss_sig`, and repeated the check with copies in which one bit of the signature was changed.

- `ss_check.txt`: the original output. Part A is the result; the other parts document the
  environment. Two column names are German: `manip_ohne` is the changed copy checked *without*
  the option, `Grund` is the reason given by OpenSSL.
- `recheck_self_signatures.sh`: a cleaned-up version of the commands that produced part A. The
  paths at the top are those of our server.

The expected result in every row is `OK OK REJECT`.

## Repeating the measurements

You need Debian Linux (or similar), JDK 21, Maven, Python 3, GNU `time` and `taskset`; `perf` is
optional. Run from the root of the repository:

```bash
mvn clean package

# warm: about 2 hours per run
python3 benchmarks/run_industrial_benchmarks.py --profile industrial-thesis-core --iter 100 --warmup 5 --taskset-cpu 0

# cold: about 26 hours per run
python3 benchmarks/run_macro_benchmarks.py --profile thesis-core --iter 100 --warmup 5 --taskset-cpu 0 --timing-debug

# native: about 25 minutes per run, needs OpenSSL 3.5
python3 benchmarks/run_openssl_benchmarks.py --profile openssl-thesis-core --iter 100 --warmup 5 --taskset-cpu 0

# interoperability: needs OpenSSL 3.5 with oqs-provider; set OPENSSL_MODULES to its folder
python3 pqcli_openssl_interop_once.py
```

Times depend on the machine. [benchmarks/README.md](../benchmarks/README.md) explains the scripts.

## Good to know

- **Changes to the original data:** the server's host name was replaced by `benchmark-server` and
  its home directory by `/home/user`. The logs of each run were packed into one archive. Nothing
  else was changed. Paths in the CSV files point to the original server.
- **Cold runs** were started through `perf stat`, with pqcli's timing output switched on
  (`PQCLI_TIMING_DEBUG=1`).
- **Names:** `industrial`, `macro` and `openssl` are the script names for the warm, cold and
  native suites. `thesis-core` is the name of the configuration.
- **Outdated note:** `metadata.json` of the cold runs mentions "~900-1000 ms on the reference VM".
  This is an old fixed text in the script, not a measurement.
- **Keys:** the `.pem` files are test keys generated by the runs. They protect nothing.
