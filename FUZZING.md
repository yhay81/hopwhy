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

The weekly ClusterFuzzLite batch on `main` uses the redaction-sensitive URL
and versioned report fixture as seeds.
Its 15-minute fuzz run exceeds the hosted job's one-minute limit. Completed
findings are published to GitHub code scanning. Corpus pruning and `main`
comparison builds have separate workflows.

Reports and URLs can contain private topology or query data. Keep minimized
crashes private until reviewed, add a deterministic regression test, and use
[SECURITY.md](SECURITY.md) for security-relevant findings.
