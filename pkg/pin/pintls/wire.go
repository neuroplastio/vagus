package pintls

// A keyring's saved state, a msgpack map keyed by its fields' names with
// msgp's generated codec and no other methods.

//go:generate msgp -marshal=false -tests=false -unexported
//msgp:newtime
//msgp:limit arrays:8 maps:8

type msgState struct {
	Leaves []msgStateLeaf `msg:"leaves,limit=8"`
}

type msgStateLeaf struct {
	Certificate []byte `msg:"certificate,limit=4096"`
	Key         []byte `msg:"key,limit=1024"`
	Noise       []byte `msg:"noise,limit=32"`
}
