# Examples

| Example | What it shows |
| --- | --- |
| [quic-echo](quic-echo) | The smallest round trip: a QUIC echo service and client, with the CLI's relay and connector. The README's five-minute try uses it. |
| [chat](chat) | From end to end: a service that embeds the connector and serves WebTransport, and a page that dials it through the relay. |
| [compose](compose) | The relay and the connector as containers, with Docker Compose. |
| [browser](../pkg/browser/example) | The TinyGo browser client, against a WebTransport echo service. |
