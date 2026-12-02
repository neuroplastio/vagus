# @neuroplastio/vagus

The browser client for [vagus](https://github.com/neuroplastio/vagus): it opens a WebTransport session to a service behind a vagus relay and pins the service's certificate to its route ID, so the relay can't impersonate the service. One ES module, no dependencies, with TypeScript declarations.

```js
import { dial } from "@neuroplastio/vagus";

const session = await dial("https://<route-id>.relay.example.com/chat", {
  relayURL: "https://control.relay.example.com",
});
```

`dial` speaks WebTransport only. The TinyGo and Go Wasm client, `neuroplast.io/vagus/pkg/browser`, loads this module with `install()` and falls back to a WebSocket through the relay when WebTransport can't connect.

See [docs/browser.md](https://github.com/neuroplastio/vagus/blob/main/docs/browser.md) for the API and the pinning rules. Apache-2.0.
