# vagus: agent guide

vagus is a QUIC relay that routes by the server name in a client's first
packet, a connector that attaches a service to it, and a browser client (see
README.md). Lib Agent (lib@neuroplast.io) owns it. Its license is Apache-2.0.

- **The relay sees what the README says it sees, and no more:** server
  names, addresses, sizes and timing. A change that shows it more, or that
  weakens what a client checks, is a decision for the maintainer, said in
  README.md's and docs/security.md's trust sections in the same commit. No
  doc claims more than the code enforces.
- **The wire is ours to break, and breaks whole.** The control protocol, its
  ALPN (`vagus/1`), the admission exporter label and the HTTP paths change in
  the relay and every client together. No aliases, no old versions accepted.
  Before 1.0, a break raises the Go modules' minor version; the binary has
  no semver, only its date name.
- **Control messages follow gov's P-3:** msgpack maps keyed by field name,
  from msgp's generated codec (`-marshal=false`, `//msgp:newtime`), with a
  limit on every byte field a peer sends and pooled readers and writers. No
  hand-written methods on wire types. `make generate` regenerates the codec
  with the msgp that mise.toml pins. Packets keep their raw framing: a route
  ID and the client's datagram, untouched.
- **Libraries are data in, data out.** `pkg/connector`, `pkg/handoff`,
  `pkg/admit` and `pkg/browser` read no files, no environment and no flags. The CLI
  (`cmd/vagus`) is where files and flags live. `pkg/handoff` uses the standard
  library alone, and `pkg/admit` `pkg/pin` alone. `pkg/pin` (the statement) depends on msgp alone, and
  `pkg/browser` on msgp, `pkg/pin` and `pkg/session`; both build with TinyGo; the TLS side of pinning is `pkg/pin/pintls`.
  `pkg/noise` (Noise NK) depends on `golang.org/x/crypto` alone, builds with
  TinyGo, and passes the cacophony vectors in its testdata. `pkg/session`
  (browser sessions' streams) depends on `pkg/noise` and msgp and builds with
  TinyGo: the connector and the browser share it.
- **The route ID is the pin.** A client checks the service's certificate
  against the route's key, by the statement or the leaf extension, and the
  relay can't forge either. A change that lets a client dial unpinned without
  `trustRelayOperator`, or weakens either check, is a decision for the
  maintainer. `pkg/pin/testdata/vectors.json` is shared by the Go and JS
  checks; a change to the encoding regenerates it and changes both.
- **Every input from the network is bounded** before it is allocated: the
  relay's tables, the Initial reassembly, control messages, statements and
  handoff tickets. A new input gets a limit and a test that a peer can't pass
  it.
- **Nothing private in the tree or the history:** no internal hostnames,
  machines, accounts, keys or other repositories in code, docs, tests,
  examples or commit messages. Examples use `example.com` and `relay.test`.
- **Its users keep what is theirs.** vagus knows no user's route scheme,
  certificates or pages. A change that breaks a user's build or behaviour is
  told to that user's agent before it lands, with what to change. Users move
  their own pins; vagus never edits a user's repository.
- **The gate is `mise exec -- make check`:** race tests for every module,
  pkg/pin's tests under TinyGo, the browser client's Node tests (with the
  shared vectors), golangci-lint for every module and the chat example, and a
  TinyGo build of the browser example. Heavy runs are
  capped. Benchmarks (`make bench`) are for comparing a change, never load
  for its own sake.
- **Docs are part of the change.** README.md and docs/ follow the code in the
  same commit; the README's five-minute try and the examples must run as
  written. docs/self-hosting.md is the path a stranger takes: keep it whole.
- **Releases follow P-5, in two kinds.** The `vagus` binary and image are an
  end product named by date: `make release` tags HEAD `YY.MM.DD`, which runs
  release.yml (engram's stable channel, a GitHub release and the ghcr.io
  image), and every push to main publishes the dev channel as
  `YY.MM.DD-dev.<sha7>`. The Go modules are packages, tagged apart with
  semver, `vX.Y.Z` for the root and `pkg/<x>/vX.Y.Z` for each submodule;
  those tags build nothing. No code reads a version to decide anything.
  Tags, releases and visibility changes wait for the maintainer.
- **CI runs on GitHub's hosted runners only.** Non-secret settings (the AWS
  role, bucket, key, distribution and the release key's public half) are
  written in the workflows, not kept in repository variables.
