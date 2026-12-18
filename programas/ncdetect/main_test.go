package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLerPortas(t *testing.T) {
	p, err := lerPortas("4444, 9001,10-12,4444")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.ReplaceAll(strconvInts(p), " ", ","); got != "4444,9001,10,11,12" {
		t.Errorf("portas = %s", got)
	}
	if todas, _ := lerPortas("-"); len(todas) != 65535 {
		t.Errorf("\"-\" deu %d portas", len(todas))
	}
	for _, ruim := range []string{"0", "70000", "9-3", "abc", ""} {
		if _, err := lerPortas(ruim); err == nil {
			t.Errorf("%q deveria ser recusado", ruim)
		}
	}
}

func strconvInts(p []int) string {
	s := make([]string, len(p))
	for i, v := range p {
		s[i] = strconv.Itoa(v)
	}
	return strings.Join(s, " ")
}

func TestClassificar(t *testing.T) {
	casos := []struct {
		porta, ttl int
		nivel      string
	}{
		{4444, 64, "provavel"},
		{1337, 64, "provavel"},
		{31337, 63, "provavel"},
		{22, 64, "servico"},
		{80, 64, "servico"},
		{49668, 127, "servico"},
		{49668, 64, "possivel"},
		{23456, 64, "possivel"},
	}
	for _, c := range casos {
		if got := classificar(resposta{porta: c.porta, ttl: c.ttl, aberta: true}).nivel; got != c.nivel {
			t.Errorf("porta %d ttl %d: %s, queria %s", c.porta, c.ttl, got, c.nivel)
		}
	}
}

func TestChecksumConfere(t *testing.T) {
	src, dst := net.IPv4(10, 0, 0, 1), net.IPv4(10, 0, 0, 2)
	seg := montarTCP(src, dst, 45000, 4444, flagSYN, 12345, 0)
	if checksumTCP(src, dst, seg) != 0 {
		t.Fatal("checksum do segmento montado não confere")
	}
	if seg[13] != flagSYN || binary.BigEndian.Uint16(seg[2:4]) != 4444 {
		t.Fatal("flags ou porta de destino erradas")
	}
}

func pacote(src net.IP, sport, dport int, flags byte, ack uint32) []byte {
	ip := make([]byte, 20)
	ip[0], ip[8], ip[9] = 0x45, 64, 6
	copy(ip[12:16], src.To4())
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], uint16(sport))
	binary.BigEndian.PutUint16(tcp[2:4], uint16(dport))
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 64240)
	return append(ip, tcp...)
}

func TestLerResposta(t *testing.T) {
	alvo, outro := net.IPv4(10, 0, 0, 2), net.IPv4(10, 0, 0, 9)
	const sport, ack = 45000, 101
	if r, ok := lerResposta(pacote(alvo, 4444, sport, flagSYN|flagACK, ack), alvo, sport, ack); !ok || !r.aberta || r.porta != 4444 || r.ttl != 64 {
		t.Errorf("SYN-ACK não virou porta aberta: %+v %v", r, ok)
	}
	if r, ok := lerResposta(pacote(alvo, 81, sport, flagRST|flagACK, ack), alvo, sport, ack); !ok || r.aberta {
		t.Errorf("RST não virou porta fechada: %+v %v", r, ok)
	}
	ignorar := map[string][]byte{
		"outro host":        pacote(outro, 4444, sport, flagSYN|flagACK, ack),
		"outra porta local": pacote(alvo, 4444, sport+1, flagSYN|flagACK, ack),
		"ack de outro SYN":  pacote(alvo, 4444, sport, flagSYN|flagACK, ack+7),
		"nosso próprio SYN": pacote(alvo, 4444, sport, flagSYN, 0),
	}
	for nome, b := range ignorar {
		if _, ok := lerResposta(b, alvo, sport, ack); ok {
			t.Errorf("%s deveria ser ignorado", nome)
		}
	}
}

func TestAchaListenerSemConectar(t *testing.T) {
	if _, err := novaSonda(net.IPv4(127, 0, 0, 1), 100); errors.Is(err, errSemPermissao) {
		t.Skip("sem CAP_NET_RAW")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	porta := ln.Addr().(*net.TCPAddr).Port
	aceitou := make(chan struct{}, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			c.Close()
			aceitou <- struct{}{}
		}
	}()

	bin := t.TempDir() + "/ncdetect"
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-p", "-", "--rate", "20000", "-t", "500ms", "--retries", "0", "-json", "127.0.0.1")
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("ncdetect: %v", err)
	}

	var kinds []string
	var achado map[string]any
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		var e map[string]any
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("linha não é JSON: %s", sc.Text())
		}
		kinds = append(kinds, e["kind"].(string))
		if e["kind"] == "finding" && int(e["port"].(float64)) == porta {
			achado = e
		}
		if e["kind"] == "end" && e["ok"] != true {
			t.Fatalf("end com erro: %v", e)
		}
	}
	if len(kinds) < 2 || kinds[0] != "begin" || kinds[len(kinds)-1] != "end" {
		t.Fatalf("contrato begin…end quebrado: %v", kinds)
	}
	if ctx.Err() != nil {
		t.Fatal("ncdetect não terminou em 60 s")
	}
	if achado == nil || achado["ftype"] != "nc-listener-possivel" || int(achado["port"].(float64)) != porta {
		t.Fatalf("listener na %d não virou achado: %s", porta, out)
	}

	select {
	case <-aceitou:
		t.Fatal("a conexão chegou ao accept(): a varredura consumiria um nc")
	case <-time.After(700 * time.Millisecond):
	}
}
