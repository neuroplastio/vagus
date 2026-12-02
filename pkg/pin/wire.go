package pin

import "time"

// The pin's wire types. A statement travels signed: msgSigned holds the
// encoded msgStatement and the identity key's signature over it, so a reader
// checks the exact bytes that were signed before it decodes them. Each is a msgpack map keyed by its fields' names,
// with msgp's generated codec and no other methods, and every field a peer
// sends carries a limit msgp checks before it allocates.

//go:generate msgp -marshal=false -tests=false -unexported
//msgp:newtime
//msgp:timezone utc
//msgp:limit arrays:8 maps:8

type msgSigned struct {
	Statement []byte `msg:"statement,limit=3584"`
	Signature []byte `msg:"signature,limit=64"`
}

type msgStatement struct {
	Key    []byte        `msg:"key,limit=32"`
	Leaves []msgLeaf     `msg:"leaves,limit=4"`
	Noise  []msgNoiseKey `msg:"noise,limit=4"`
	Data   []byte        `msg:"data,limit=2048"`
}

type msgLeaf struct {
	SHA256    []byte    `msg:"sha256,limit=32"`
	NotBefore time.Time `msg:"not_before"`
	NotAfter  time.Time `msg:"not_after"`
}

type msgNoiseKey struct {
	Key       []byte    `msg:"key,limit=32"`
	NotBefore time.Time `msg:"not_before"`
	NotAfter  time.Time `msg:"not_after"`
}

// A pass travels signed as a statement does: msgSignedPass holds the encoded
// msgPass and the route's identity key's signature over it.
type msgSignedPass struct {
	Pass      []byte `msg:"pass,limit=160"`
	Signature []byte `msg:"signature,limit=64"`
}

type msgPass struct {
	Route     []byte    `msg:"route,limit=32"`  // the route's identity key
	Client    []byte    `msg:"client,limit=32"` // the client's Ed25519 key
	NotBefore time.Time `msg:"not_before"`
	NotAfter  time.Time `msg:"not_after"`
}

// msgAdmission is the body of a request for a ticket with a pass: the pass,
// when the client signed, and the client key's signature over
// the admission message (docs/protocol.md, Passes).
type msgAdmission struct {
	Pass      []byte    `msg:"pass,limit=256"`
	At        time.Time `msg:"at"`
	Signature []byte    `msg:"signature,limit=64"`
}

// A clearance travels sealed: msgSealedClearance holds the encoded
// msgClearance and the relay's HMAC over it and the page's origin.
type msgSealedClearance struct {
	Clearance []byte `msg:"clearance,limit=96"`
	MAC       []byte `msg:"mac,limit=32"`
}

type msgClearance struct {
	Client    []byte    `msg:"client,limit=32"` // the client's Ed25519 key
	NotBefore time.Time `msg:"not_before"`
	NotAfter  time.Time `msg:"not_after"`
}
