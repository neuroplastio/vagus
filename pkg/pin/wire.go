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
