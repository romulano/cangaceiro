package main

import (
	"encoding/hex"
	"testing"
	"time"
)

func TestRC4HMAC(t *testing.T) {
	key, _ := hex.DecodeString("8846f7eaee8fb117ad06bdd830b7586c")
	confounder := []byte("ABCDEFGH")
	plaintext := []byte("hello-kerberos")
	got, err := rc4HMACEncryptC(key, 1, plaintext, confounder)
	if err != nil {
		t.Fatal(err)
	}
	want := "3057d14f2f045e08749839284633d97dbb82c0bea1d2d63a1e548a56094019baadfc5a63d5cc"
	if hex.EncodeToString(got) != want {
		t.Fatalf("rc4-hmac divergente:\n got=%s\nwant=%s", hex.EncodeToString(got), want)
	}
}

func TestNTLM(t *testing.T) {
	cases := map[string]string{
		"":         "31d6cfe0d16ae931b73c59d7e0c089c0",
		"password": "8846f7eaee8fb117ad06bdd830b7586c",
		"admin":    "209c6174da490caeb422f3fa5a7ae634",
	}
	for pw, want := range cases {
		h := ntlmBytes(pw)
		if hex.EncodeToString(h[:]) != want {
			t.Errorf("NTLM(%q)=%s, quer %s", pw, hex.EncodeToString(h[:]), want)
		}
	}
}

func TestASREQParses(t *testing.T) {
	msg, err := buildASREQ("j.doe", "corp-a.lab", nil, 12345, time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	root, _, err := parseTLV(msg, 0)
	if err != nil {
		t.Fatalf("AS-REQ não parseia: %v", err)
	}
	if root.class != 1 || root.num != 10 {
		t.Fatalf("esperava [APPLICATION 10], veio class=%d num=%d", root.class, root.num)
	}
	kids, err := root.children()
	if err != nil || len(kids) == 0 || kids[0].tag != tagSequence {
		t.Fatalf("KDC-REQ ausente: %v", err)
	}
	if _, ok := findContextChild(kids[0], 4); !ok {
		t.Fatal("req-body [4] ausente")
	}
}
