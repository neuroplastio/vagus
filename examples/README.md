# Examples

| Example | Description |
| --- | --- |
| [quic-echo](quic-echo) | Minimal QUIC echo service and client using `vagus relay` and `vagus connect` (used in [Local setup](../docs/local-setup.md)) |
| [chat](chat) | End-to-end WebTransport chat room: embeds `pkg/connector`, pins certificates with `pkg/pin/pintls`, and serves a browser page |
| [compose](compose) | Running `vagus relay` and `vagus connect` with Docker Compose |
| [browser](../pkg/browser/example) | TinyGo Wasm browser client dialing a WebTransport echo service |
