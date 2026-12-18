package main

import (
	"encoding/hex"
	"testing"
)

func TestNTLMv2Response(t *testing.T) {
	nt, _ := hex.DecodeString("8846f7eaee8fb117ad06bdd830b7586c")
	sc, _ := hex.DecodeString("1122334455667788")
	ti, _ := hex.DecodeString("02000a004100540054000000")
	cc, _ := hex.DecodeString("aabbccddeeff0011")
	resp, _ := ntlmv2Response(nt, "svc_scada", "CORP-A.LAB", sc, ti, cc, 132000000000000000)
	want := "b81afd249af4a0d20df6d907f0f79685010100000000000000005af64cf5d401aabbccddeeff00110000000002000a00410054005400000000000000"
	if hex.EncodeToString(resp) != want {
		t.Fatalf("NTLMv2 divergente:\n got=%s\nwant=%s", hex.EncodeToString(resp), want)
	}
}

func TestNTLMv2VectorsNT(t *testing.T) {
	if h := ntlmBytes("password"); hex.EncodeToString(h[:]) != "8846f7eaee8fb117ad06bdd830b7586c" {
		t.Fatalf("NT hash de password errado: %x", h)
	}
}
