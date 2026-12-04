# Contributing

Thanks for helping organizations find what to rotate.

## Development

```sh
go test ./...                     # unit, integration and end-to-end tests (no network)
go test -race ./...               # Linux/macOS
go vet ./...
gofmt -l .                        # must print nothing
go test ./internal/detect -run '^$' -fuzz '^FuzzDetectors$' -fuzztime 60s   # fuzz a parser
python scripts/validate_sarif.py sarif-2.1.0.json out.sarif               # SARIF schema + GitHub upload rules
```

Tests must not need the network (the probe and GitHub tests use local servers). Fuzz targets live in `*/fuzz_test.go`; failing inputs saved under `testdata/fuzz/` are permanent regression tests, so commit them.

## Adding a detector

1. Add a file in `internal/detect/` with a cheap `match` prefilter and a `detect` function, and register it in `detectors` in `detect.go`.
2. Return `Hit`s with an algorithm from `internal/policy`. **Never put secret values in a hit:** use names, line numbers, public fingerprints and algorithms only.
3. Add the rule to `internal/rules/rules.go` with a plain-language "why" and concrete remediation.
4. Add tests for: a vulnerable case, a post-quantum or clean case that must **not** be flagged, and malformed input.

## Adding an importer

Importers in `internal/importer/` turn an exported inventory into findings. Detect the format from its shape, keep only metadata, and use `finding.Fingerprint` for any secret value you are given.

## Policy changes

`internal/policy/policy.go` is the single source of truth for algorithm status. Policy changes need a public source, a bump of `policy.Version`, and a README update.
