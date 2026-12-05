package protocol

//go:generate msgp -marshal=false -tests=false -unexported
//msgp:newtime
//msgp:limit arrays:4096 maps:8

type msgHello struct {
	Mode     string `msg:"mode"`
	Key      []byte `msg:"key,limit=32"`
	Sessions bool   `msg:"sessions"`
	Observe  bool   `msg:"observe"`
}

// Address is the connector's address as the relay sees it, when the hello
// asked; a relay that predates it sends none.
type msgChallenge struct {
	Nonce   []byte `msg:"nonce,limit=32"`
	Address string `msg:"address"`
}

type msgProof struct {
	Signature []byte `msg:"signature,limit=64"`
}

type msgAdmitted struct{}

type msgStatement struct {
	Statement []byte `msg:"statement,limit=4096"`
}

type msgStored struct{}

// msgOpened heads a stream the relay opens: a session from Origin, or, with
// no stream to follow, Observed, the connector's address as the relay now
// sees it.
type msgOpened struct {
	Origin   string `msg:"origin"`
	Observed string `msg:"observed"`
}
