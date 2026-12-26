package main

import (
	"bytes"
	"encoding/hex"
	"encoding/xml"
	"strings"
	"testing"
)

func TestNTHash(t *testing.T) {
	// vetor conhecido: NT hash de "password"
	got := ntlmBytes("password")
	want, _ := hex.DecodeString("8846f7eaee8fb117ad06bdd830b7586c")
	if !bytes.Equal(got[:], want) {
		t.Fatalf("ntlmBytes(password) = %x, queria %x", got, want)
	}
}

func TestPSEncode(t *testing.T) {
	// [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("whoami"))
	if got := psEncode("whoami"); got != "dwBoAG8AYQBtAGkA" {
		t.Fatalf("psEncode(whoami) = %q", got)
	}
}

func TestXMLEsc(t *testing.T) {
	if got := xmlEsc("a<b>c"); got != "a&lt;b&gt;c" {
		t.Fatalf("xmlEsc = %q", got)
	}
	if got := xmlEsc("x&y"); got != "x&amp;y" {
		t.Fatalf("xmlEsc(&) = %q", got)
	}
}

const createResp = `<?xml version="1.0"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
  xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
  xmlns:x="http://schemas.xmlsoap.org/ws/2004/09/transfer"
  xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
  xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
 <s:Header></s:Header>
 <s:Body>
  <x:ResourceCreated>
   <a:ReferenceParameters>
    <w:SelectorSet><w:Selector Name="ShellId">SHELL-ABC-123</w:Selector></w:SelectorSet>
   </a:ReferenceParameters>
  </x:ResourceCreated>
  <rsp:Shell><rsp:ShellId>SHELL-ABC-123</rsp:ShellId><rsp:Owner>CORP\u</rsp:Owner></rsp:Shell>
 </s:Body>
</s:Envelope>`

const receiveDone = `<?xml version="1.0"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
  xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
 <s:Body>
  <rsp:ReceiveResponse>
   <rsp:Stream Name="stdout" CommandId="CID-1">aGVsbG8K</rsp:Stream>
   <rsp:Stream Name="stderr" CommandId="CID-1"></rsp:Stream>
   <rsp:CommandState CommandId="CID-1" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done">
    <rsp:ExitCode>0</rsp:ExitCode>
   </rsp:CommandState>
  </rsp:ReceiveResponse>
 </s:Body>
</s:Envelope>`

func TestFindShellID(t *testing.T) {
	if got := firstElemText([]byte(createResp), "ShellId"); got != "SHELL-ABC-123" {
		t.Fatalf("ShellId = %q", got)
	}
	if got := selectorValue([]byte(createResp), "ShellId"); got != "SHELL-ABC-123" {
		t.Fatalf("selectorValue(ShellId) = %q", got)
	}
}

func TestParseReceive(t *testing.T) {
	data := []byte(receiveDone)
	streams := findElems(data, "Stream")
	if len(streams) != 2 {
		t.Fatalf("esperava 2 Stream, veio %d", len(streams))
	}
	if streams[0].attr["Name"] != "stdout" {
		t.Fatalf("Name do 1º stream = %q", streams[0].attr["Name"])
	}
	// o texto do stdout é base64 de "hello\n"
	if strings.TrimSpace(streams[0].text) != "aGVsbG8K" {
		t.Fatalf("stdout b64 = %q", streams[0].text)
	}
	cs := firstElem(data, "CommandState")
	if cs == nil || !strings.HasSuffix(cs.attr["State"], "/Done") {
		t.Fatalf("CommandState/State = %+v", cs)
	}
	if got := firstElemText(data, "ExitCode"); got != "0" {
		t.Fatalf("ExitCode = %q", got)
	}
}

func TestEnvelopeWellFormed(t *testing.T) {
	w := &winrmClient{toURL: "http://host:5985/wsman", opTimeout: 60}
	env := w.envelope(actCommand, "SHELL-1", "", `<rsp:CommandLine><rsp:Command>whoami</rsp:Command></rsp:CommandLine>`)
	// precisa ser XML bem-formado
	dec := xml.NewDecoder(bytes.NewReader(env))
	for {
		if _, err := dec.Token(); err != nil {
			if err.Error() == "EOF" {
				break
			}
			t.Fatalf("envelope mal-formado: %v", err)
		}
	}
	s := string(env)
	for _, want := range []string{actCommand, rcCmd, `Name="ShellId">SHELL-1<`, "<a:To>http://host:5985/wsman</a:To>", "PT60S"} {
		if !strings.Contains(s, want) {
			t.Fatalf("envelope não contém %q", want)
		}
	}
}

func TestNegotiateToken(t *testing.T) {
	tok := negotiateToken([]string{"Negotiate", "NTLM TlRMTVNTUAACAAAA"})
	if tok != "TlRMTVNTUAACAAAA" {
		t.Fatalf("token = %q", tok)
	}
	if negotiateToken([]string{"Basic realm=x"}) != "" {
		t.Fatalf("Basic não devia casar")
	}
}

func TestSplitUserDomain(t *testing.T) {
	cases := []struct {
		raw, flag   string
		user, dom1  string
	}{
		{`CORP\admin`, "", "admin", "CORP"},
		{`admin@corp.lab`, "", "admin", "corp.lab"},
		{`admin`, "CORP", "admin", "CORP"},
		{`CORP\admin`, "OTHER", "admin", "OTHER"}, // -domain explícito vence
		{`admin`, "", "admin", ""},
	}
	for _, c := range cases {
		u, d := splitUserDomain(c.raw, c.flag)
		if u != c.user || d != c.dom1 {
			t.Fatalf("splitUserDomain(%q,%q) = (%q,%q), queria (%q,%q)", c.raw, c.flag, u, d, c.user, c.dom1)
		}
	}
}

func TestType1Type3(t *testing.T) {
	// o Type1 começa com a assinatura NTLMSSP e tipo 1
	t1 := ntlmType1()
	if !bytes.HasPrefix(t1, ntlmSignature) {
		t.Fatalf("Type1 sem assinatura NTLMSSP")
	}
	// um Type2 mínimo válido → ntlmType3 deve produzir uma mensagem Type3 com a assinatura
	ch := &challenge{serverChallenge: make([]byte, 8), targetInfo: []byte{}, flags: 0}
	nt := ntlmBytes("password")
	t3, err := ntlmType3(nt[:], "admin", "CORP", "WS", ch)
	if err != nil {
		t.Fatalf("ntlmType3: %v", err)
	}
	if !bytes.HasPrefix(t3, ntlmSignature) {
		t.Fatalf("Type3 sem assinatura NTLMSSP")
	}
}
