package session

// A session's messages. The handshake carries msgHello and msgWelcome as
// Noise payloads; after it, every Noise message is one frame. A frame's first
// byte says what it is: frameData is followed by a 4-byte stream ID and the
// stream's bytes, raw, because they are the application's and already sealed
// one frame to a message; frameControl is followed by one msgControl. Each is
// a msgpack map keyed by its fields' names, with msgp's generated codec and no
// other methods. Strings are bounded by the reader that decodes them.

//go:generate msgp -marshal=false -tests=false -unexported
//msgp:newtime
//msgp:limit arrays:8 maps:8

const (
	frameData    = 0
	frameControl = 1
)

// The kinds of msgControl.
const (
	kindOpen   = "open"   // the sender opened Stream
	kindCredit = "credit" // the sender may receive Credit more bytes on Stream (0: the session)
	kindFin    = "fin"    // the sender wrote all it will on Stream
	kindReset  = "reset"  // the sender abandoned writing on Stream, with Code
	kindStop   = "stop"   // the sender won't read Stream any more, with Code
	kindClose  = "close"  // the sender ends the session, with Code and Reason
	kindPing   = "ping"   // nothing: the sender is there
)

// msgHello is the initiator's handshake payload: the path it asks for.
type msgHello struct {
	Path string `msg:"path"`
}

// msgWelcome is the responder's handshake payload.
type msgWelcome struct{}

type msgControl struct {
	Kind   string `msg:"kind"`
	Stream uint32 `msg:"stream"`
	Credit uint32 `msg:"credit"`
	Code   uint32 `msg:"code"`
	Reason string `msg:"reason"`
}
