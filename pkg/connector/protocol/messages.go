package protocol

//go:generate msgp -marshal=false -tests=false -unexported
//msgp:newtime
//msgp:limit arrays:4096 maps:8

type msgHello struct {
	Mode     string `msg:"mode"`
	Key      []byte `msg:"key,limit=32"`
	Sessions bool   `msg:"sessions"`
}

type msgChallenge struct {
	Nonce []byte `msg:"nonce,limit=32"`
}

type msgProof struct {
	Signature []byte `msg:"signature,limit=64"`
}

type msgAdmitted struct{}

type msgStatement struct {
	Statement []byte `msg:"statement,limit=4096"`
}

type msgStored struct{}

type msgSession struct {
	Origin string `msg:"origin"`
}
