package protocol

// The control messages a connector and a relay exchange. Admission runs on
// the first stream, which then carries the link's packets in stream mode:
// hello, challenge, proof, admitted. Each published set of details runs on a
// stream of its own: details, stored. Ping sends a hello and reads the
// challenge. A stream's position says which message comes next, so a message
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

// msgDetails replaces what the relay serves browsers for the route.
type msgDetails struct {
	Body []byte `msg:"body,limit=4096"`
}

// msgStored says the relay keeps the details.
type msgStored struct{}
