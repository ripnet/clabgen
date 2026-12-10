package dhcp

import (
	"encoding/hex"
	"testing"
)

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// As SR OS 26.10 sends them in zero touch provisioning (chassis serial
// "SRSIM" on SR-SIM), and the usual forms.
func TestIdentText(t *testing.T) {
	for _, c := range []struct{ got, want string }{
		{ClientIDText(unhex("00535253494d")), "SRSIM"},               // type 0 + serial
		{ClientIDText(unhex("011cff01000000")), "1c:ff:01:00:00:00"}, // hardware type 1
		{ClientIDText([]byte("plain")), "plain"},
		{ClientIDText(unhex("ff00aa")), "0xff00aa"},
		{DUIDText(unhex("00020000197f535253494d")), "SRSIM"},           // DUID-EN, enterprise 6527
		{DUIDText(unhex("000300011cff01000000")), "1c:ff:01:00:00:00"}, // DUID-LL
		{DUIDText(unhex("0001000100000001aabbccddeeff")), "aa:bb:cc:dd:ee:ff"},
		{UserClassText(append([]byte{30}, "7750 SR-1;TiMOS-B-26.10.R1;ZTP"...)), "7750 SR-1;TiMOS-B-26.10.R1;ZTP"},
		{UserClassText([]byte("MSFT 5.0")), "MSFT 5.0"},
		{UserClass6Text(append([]byte{0, 30}, "7750 SR-1;TiMOS-B-26.10.R1;ZTP"...)), "7750 SR-1;TiMOS-B-26.10.R1;ZTP"},
		{VendorClass6Text(append([]byte{0, 0, 0x19, 0x7f, 0, 15}, "NOKIA:7750 SR-1"...)), "NOKIA:7750 SR-1"},
		{ParamListText([]byte{1, 3, 6, 66, 67}, false), "1 3 6 66 67"},
		{ParamListText([]byte{0, 23, 0, 59}, true), "23 59"},
	} {
		if c.got != c.want {
			t.Errorf("got %q, want %q", c.got, c.want)
		}
	}
}
