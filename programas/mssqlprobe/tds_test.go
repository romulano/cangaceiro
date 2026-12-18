package main

import (
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestOfuscacaoDaSenhaSegueANorma(t *testing.T) {
	got := ofuscar("abc")
	var want []byte
	for _, r := range utf16.Encode([]rune("abc")) {
		for _, b := range []byte{byte(r & 0xFF), byte(r >> 8)} {
			want = append(want, (b<<4|b>>4)^0xA5)
		}
	}
	if len(got) != len(want) {
		t.Fatalf("tamanho %d, esperava %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("byte %d: %02x, esperava %02x", i, got[i], want[i])
		}
	}
	for i, b := range got {
		d := b ^ 0xA5
		got[i] = d<<4 | d>>4
	}
	if string(got) != "a\x00b\x00c\x00" {
		t.Errorf("a ofuscação não é reversível: %q", got)
	}
}

func TestOffsetsDoLogin7ApontamParaOsDadosCertos(t *testing.T) {
	p := montarLogin7("sa", "Senha1", "master", "probe", "mssqlprobe")

	if total := binary.LittleEndian.Uint32(p); int(total) != len(p) {
		t.Errorf("o campo Length diz %d e o pacote tem %d bytes", total, len(p))
	}
	leCampo := func(idx int) string {
		base := 36 + idx*4
		off := int(binary.LittleEndian.Uint16(p[base:]))
		n := int(binary.LittleEndian.Uint16(p[base+2:]))
		if off+n*2 > len(p) {
			t.Fatalf("campo %d aponta para fora do pacote (off=%d len=%d)", idx, off, n)
		}
		u := make([]uint16, n)
		for k := 0; k < n; k++ {
			u[k] = binary.LittleEndian.Uint16(p[off+k*2:])
		}
		return string(utf16.Decode(u))
	}
	if h := leCampo(0); h != "probe" {
		t.Errorf("hostname = %q", h)
	}
	if u := leCampo(1); u != "sa" {
		t.Errorf("usuário = %q — errado, vira 'login failed' sem explicação", u)
	}
	if a := leCampo(3); a != "mssqlprobe" {
		t.Errorf("appname = %q", a)
	}
	if d := leCampo(8); d != "master" {
		t.Errorf("banco = %q", d)
	}

	base := 36 + 2*4
	off := int(binary.LittleEndian.Uint16(p[base:]))
	n := int(binary.LittleEndian.Uint16(p[base+2:]))
	cru := append([]byte{}, p[off:off+n*2]...)
	for i, b := range cru {
		d := b ^ 0xA5
		cru[i] = d<<4 | d>>4
	}
	u := make([]uint16, n)
	for k := 0; k < n; k++ {
		u[k] = binary.LittleEndian.Uint16(cru[k*2:])
	}
	if s := string(utf16.Decode(u)); s != "Senha1" {
		t.Errorf("senha = %q", s)
	}
}

func TestCabecalhoTDSEhBigEndian(t *testing.T) {
	p := montarPacote(pktLogin7, make([]byte, 10))
	if p[0] != pktLogin7 || p[1] != 0x01 {
		t.Errorf("tipo/status errados: %02x %02x", p[0], p[1])
	}
	if n := binary.BigEndian.Uint16(p[2:]); int(n) != len(p) {
		t.Errorf("tamanho %d, pacote tem %d", n, len(p))
	}
}

func TestLeituraDosTokensDaResposta(t *testing.T) {
	if v := lerResposta([]byte{0xAD, 0x00, 0x00}); !v.Aceita {
		t.Error("LOGINACK não foi lido como aceite")
	}

	msg := utf16.Encode([]rune("Login failed"))
	d := binary.LittleEndian.AppendUint32(nil, 18456)
	d = append(d, 8, 14)
	d = binary.LittleEndian.AppendUint16(d, uint16(len(msg)))
	for _, r := range msg {
		d = binary.LittleEndian.AppendUint16(d, r)
	}
	pkt := binary.LittleEndian.AppendUint16([]byte{0xAA}, uint16(len(d)))
	pkt = append(pkt, d...)
	pkt = append(pkt, 0xFD)

	v := lerResposta(pkt)
	if v.Aceita {
		t.Fatal("ERROR foi lido como aceite")
	}
	if v.Numero != 18456 || v.Estado != 8 {
		t.Errorf("erro %d state %d", v.Numero, v.Estado)
	}
	if !strings.Contains(v.Mensagem, "Login failed") {
		t.Errorf("mensagem = %q", v.Mensagem)
	}
}

func TestEstadoSeparaUsuarioInexistenteDeSenhaErrada(t *testing.T) {
	if m := motivoDoEstado(5); !strings.Contains(m, "não existe") {
		t.Errorf("state 5 = %q", m)
	}
	if m := motivoDoEstado(8); !strings.Contains(m, "EXISTE") {
		t.Errorf("state 8 devia dizer que a conta existe: %q", m)
	}
	if m := motivoDoEstado(7); !strings.Contains(m, "desabilitada") {
		t.Errorf("state 7 = %q", m)
	}
	if motivoDoEstado(999) != "" {
		t.Error("state desconhecido devia devolver vazio, não um palpite")
	}
}

func TestNomeDaCriptoCobreOsQuatroValores(t *testing.T) {
	for b, marca := range map[byte]string{
		encOff: "opcional", encOn: "ligada", encNotSup: "não suportada", encReq: "exigida",
	} {
		if n := nomeDaCripto(b); !strings.Contains(n, marca) {
			t.Errorf("0x%02x = %q, esperava conter %q", b, n, marca)
		}
	}
	if !strings.Contains(nomeDaCripto(0x9), "desconhecida") {
		t.Error("valor fora da norma devia ser dito desconhecido, não adivinhado")
	}
}

func TestTamanhoImplausivelEhRecusado(t *testing.T) {
	c := &conexaoFalsa{dados: []byte{0x04, 0x01, 0x00, 0x02, 0, 0, 1, 0}}
	if _, _, err := lerPacote(c, 0); err == nil {
		t.Fatal("tamanho menor que o cabeçalho passou")
	} else if !strings.Contains(err.Error(), "TDS") {
		t.Errorf("o erro não aponta a causa: %v", err)
	}
}

func TestState1DizQueOServidorNaoEntregaOMotivo(t *testing.T) {
	m := motivoDoEstado(1)
	if m == "" {
		t.Fatal("state 1 é o caso NORMAL de quem sonda de fora e precisa de tradução")
	}
	if !strings.Contains(m, "não diz o motivo") || !strings.Contains(m, "log") {
		t.Errorf("a tradução não explica que o estado detalhado fica no log: %q", m)
	}
}
