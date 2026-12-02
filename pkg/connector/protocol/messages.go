package protocol

// The control messages a connector and a relay exchange. Admission runs on
// the first stream, which then carries the link's packets in stream mode:
// hello, challenge, proof, admitted. Each published statement runs on a
// stream of its own: statement, stored. Each browser session runs on a stream
// the relay opens: session, then the session's bytes. Ping sends a hello and
// reads the challenge. A stream's position says which message comes next, so a message
// carries no type of its own.
//
// Each is a msgpack map keyed by its fields' names, with msgp's generated
// codec and no other methods. Each byte field carries its own limit, which
// msgp checks before it allocates; maps:8 bounds the fields a peer can send.

//go:generate msgp -marshal=false -tests=false -unexported
//msgp:newtime
//msgp:limit arrays:4096 maps:8

// msgHello asks for admission: the framing the connector wants (ModeStream or
// ModeDatagram) and its 32-byte Ed25519 public key.
type msgHello struct {
	Mode string `msg:"mode"`
	Key  []byte `msg:"key,limit=32"`
	// Sessions says the connector accepts browsers' sessions, one stream the
	// relay opens for each.
	Sessions bool `msg:"sessions"`
}

// msgChallenge is the relay's fresh 32-byte nonce.
type msgChallenge struct {
	Nonce []byte `msg:"nonce,limit=32"`
}

// msgProof is the connector's Ed25519 signature over the admission transcript.
type msgProof struct {
	Signature []byte `msg:"signature,limit=64"`
}

// msgAdmitted says the relay holds the route.
type msgAdmitted struct{}

// msgStatement replaces the statement the relay serves for the route: the
// route's signed pin (package pin), which the relay checks before it keeps it.
type msgStatement struct {
	Statement []byte `msg:"statement,limit=4096"`
}

// msgStored says the relay keeps the statement.
type msgStored struct{}

// msgSession begins each stream the relay opens for a browser's session: the
// page's Origin as the browser sent it. The session's own bytes follow.
type msgSession struct {
	Origin string `msg:"origin"`
}
