package main

import (
	"strings"
	"testing"
)

// TestNTLMMaiusculoQuebra: NT hash informado em MAIUSCULAS tem de quebrar. O digest NTLM
// e hex do MD4 e precisa ser minusculado como os demais hex; antes ficava fora do ToLower
// e nunca batia com rawDigest, que produz hex minusculo.
func TestNTLMMaiusculoQuebra(t *testing.T) {
	// NT hash de "password" (vetor conhecido), em maiusculas.
	o := &options{single: "8846F7EAEE8FB117AD06BDD830B7586C", format: "ntlm"}
	ts := loadTargets(o)
	if len(ts) != 1 {
		t.Fatalf("esperava 1 alvo, veio %d", len(ts))
	}
	tgt := ts[0]
	if tgt.typ != htNTLM {
		t.Fatalf("tipo deveria ser ntlm, veio %q", htName[tgt.typ])
	}
	if tgt.digest != strings.ToLower(tgt.digest) {
		t.Fatalf("digest NTLM precisa ficar minusculo, veio %q", tgt.digest)
	}
	if !matches(tgt, "password") {
		t.Fatalf("NT hash em maiusculas de 'password' nao quebrou (digest=%q)", tgt.digest)
	}
}
