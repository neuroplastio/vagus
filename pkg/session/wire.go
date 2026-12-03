package session

//go:generate msgp -marshal=false -tests=false -unexported
//msgp:newtime
//msgp:limit arrays:8 maps:8

const (
	frameData    = 0
	frameControl = 1
)

const (
	kindOpen   = "open"
	kindCredit = "credit"
	kindFin    = "fin"
	kindReset  = "reset"
	kindStop   = "stop"
	kindClose  = "close"
	kindPing   = "ping"
)

type msgHello struct {
	Path string `msg:"path"`
}

type msgWelcome struct{}

type msgControl struct {
	Kind   string `msg:"kind"`
	Stream uint32 `msg:"stream"`
	Credit uint32 `msg:"credit"`
	Code   uint32 `msg:"code"`
	Reason string `msg:"reason"`
}
