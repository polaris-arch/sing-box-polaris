package libbox

import (
	"testing"

	"github.com/sagernet/sing-box/daemon"

	"google.golang.org/protobuf/proto"
)

func TestEncryptedDNSStateStatusWire(t *testing.T) {
	for _, wire := range []struct {
		data []byte
		want int32
	}{
		{nil, 0},
		{[]byte{10 << 3, 1}, 1},
		{[]byte{10 << 3, 2}, 2},
	} {
		var status daemon.Status
		if err := proto.Unmarshal(wire.data, &status); err != nil {
			t.Fatal(err)
		}
		if got := statusMessageFromGRPC(&status).EncryptedDnsState; got != wire.want {
			t.Fatalf("encrypted DNS state = %d, want %d", got, wire.want)
		}
	}
}
