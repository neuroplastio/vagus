package pin

import "time"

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

type msgSignedPass struct {
	Pass      []byte `msg:"pass,limit=160"`
	Signature []byte `msg:"signature,limit=64"`
}

type msgPass struct {
	Route     []byte    `msg:"route,limit=32"`
	Client    []byte    `msg:"client,limit=32"`
	NotBefore time.Time `msg:"not_before"`
	NotAfter  time.Time `msg:"not_after"`
}

type msgAdmission struct {
	Pass      []byte    `msg:"pass,limit=256"`
	At        time.Time `msg:"at"`
	Signature []byte    `msg:"signature,limit=64"`
}

type msgSealedClearance struct {
	Clearance []byte `msg:"clearance,limit=96"`
	MAC       []byte `msg:"mac,limit=32"`
}

type msgClearance struct {
	Client    []byte    `msg:"client,limit=32"`
	NotBefore time.Time `msg:"not_before"`
	NotAfter  time.Time `msg:"not_after"`
}
