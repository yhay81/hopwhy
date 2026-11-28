# Fuzzing HopWhy

HopWhy fuzzes its two offline untrusted-input boundaries with
AddressSanitizer. The `target_and_report` target exercises URL parsing,
IPv6 classification, address permission policy, and redaction for arbitrary
UTF-8, plus the production report size bound, typed JSON parser, schema check,
and integrity digest.

Install a current nightly toolchain and the pinned local runner, then run:

```bash
cargo install cargo-fuzz --version 0.13.2 --locked
mkdir -p fuzz/corpus/target_and_report
cp fuzz/seeds/*.txt fuzz/corpus/target_and_report/
cp tests/fixtures/contracts/v0.1/dns-failure.report.json \
  fuzz/corpus/target_and_report/
cargo +nightly fuzz run target_and_report -- -max_total_time=300
```

Fuzzing a change is optional. To test a pull request, check out its branch
and run the commands above. The five-minute limit applies to the fuzz run
after the target has compiled. Omit `-max_total_time=300` for a longer run.

## Manual maintenance

Run the following commands individually from a checkout of `main` with the
corpus seeded as above. The comparison build uses a commit-specific directory
so a later build cannot replace it.

```bash
# Keep a comparison build for the checked-out commit.
cargo +nightly fuzz build --target-dir "$PWD/fuzz/target/baselines/$(git rev-parse HEAD)" target_and_report

# Run a 15-minute batch against the local corpus.
cargo +nightly fuzz run target_and_report -- -max_total_time=900

# Minimize the accumulated local corpus in place.
cargo +nightly fuzz cmin target_and_report
```

The ClusterFuzzLite comparison build, batch and pruning workflows can each
be started from GitHub Actions using **Run workflow** on `main`. Hosted jobs
still have a one-minute limit. Use the local commands for a full run. Local
builds, corpora and findings stay on the machine.

Reports and URLs can contain private topology or query data. Keep minimized
crashes private until reviewed, add a deterministic regression test, and use
[SECURITY.md](SECURITY.md) for security-relevant findings.
