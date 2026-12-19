# Contributing

Thanks for helping. tunnelbench is a single Go package (`package main`) that uses only the standard
library. Please keep it that way: a change that adds a dependency needs a very good reason.

## Build

Go 1.26 or newer.

```bash
make build            # ./tunnelbench with version, commit and build date
./tunnelbench --version
```

## Tests

```bash
make test             # go test ./...
make test-race        # go test -race ./... (what CI runs)
make lint             # go vet (twice: also with -tags kernelstub), gofmt, staticcheck
```

- **staticcheck** is pinned in the Makefile and run with `go run`, so nothing has to be installed,
  but the first `make lint` needs network access to download it. It is built with the module's Go
  version (`GOTOOLCHAIN=$(go env GOVERSION)`), because a staticcheck built with an older Go cannot
  read a newer standard library.
- **End-to-end tests** (`e2e_test.go`, `cli_test.go`) build the real binary once with
  `-tags kernelstub` and run it against in-process proxies and file servers. The `kernelstub` tag
  replaces the generator's kernel readings with a fixed healthy host, so e2e results do not depend
  on the machine running them. To run the compiled tests where no Go toolchain exists (for example
  in a container), point `PROXY_CAPACITY_BIN` at a prebuilt binary.
- Some tests run real paced load for a few seconds. On a very busy machine the payload rate can
  fall just short, or the generator self-check can report a lagging scheduler; those tests accept
  exactly that outcome and nothing else. If a test is flaky for any other reason, that is a bug:
  please report it.
- `inspect static` and `inspect dynamic` read Linux `/proc` and `/sys`. Their tests use copied trees
  under `testdata/`, so they run on macOS too.

## The one rule for fixes

**Every bug fix comes with a test that fails before the fix and passes after it.** Write the test
first, run it, and paste the failing output into the pull request. A test that has never failed
proves nothing about the fix.

## Commits

- One logical change per commit, so it can be reverted alone.
- Subject: `area: what changes, in plain words`, lower case, no trailing period, about 70
  characters at most. Examples: `redact: cut relative paths to their last element too`,
  `report: mark sampled percentiles on hold and step rows`.
- Body: what was wrong (a concrete case: this input gave that wrong result), and what the fix does.

## Pull requests

1. Fork, branch from `main`, and keep the branch focused on one topic.
2. Run `make lint` and `make test-race` before pushing.
3. Open the pull request against `main` and fill in the template. CI runs build, lint and the race
   suite on Ubuntu and macOS; both must be green.
4. Update the docs (`README.md`, `docs/`) when behaviour, flags or output change.
5. Pull requests are merged with a merge commit.

## Reports in issues

Run reports and inspect snapshots contain host names, IPs and URLs. Before attaching one, run
`tunnelbench redact` on it and attach only the `.public` copy. If you find a value that `redact`
did not replace, do not open a public issue: report it privately (see [SECURITY.md](SECURITY.md)).
