package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestServirRespondeUmGatePeloSocket(t *testing.T) {
	a := analistaComResposta(t, `{"decisoes":[
	  {"verbo":"descartar_cluster","cluster":1,"porque":"1163 respostas, len 362 idêntico em todas"}
	],"nota":"dois gabaritos, zero descoberta"}`)

	sock := filepath.Join(t.TempDir(), "auditor.sock")
	ctx, parar := context.WithCancel(context.Background())
	defer parar()
	pronto := make(chan error, 1)
	go func() { pronto <- Servir(ctx, a, NovaSaida(false), sock) }()

	c := conectar(t, sock)
	defer c.Close()

	pedido, _ := json.Marshal(PedidoGate{
		ID: "1", Gate: GateLote,
		Payload: json.RawMessage(`{"total":133635,"clusters":[{"n":1163,"simhash_unico":true}]}`),
	})
	if _, err := c.Write(append(pedido, '\n')); err != nil {
		t.Fatal(err)
	}

	sc := bufio.NewScanner(c)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	if !sc.Scan() {
		t.Fatalf("o auditor não respondeu: %v", sc.Err())
	}
	var r RespostaGate
	if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
		t.Fatalf("resposta ilegível %q: %v", sc.Text(), err)
	}
	if !r.OK || r.ID != "1" {
		t.Fatalf("resposta fora do contrato: %+v", r)
	}
	if len(r.Decisoes) != 1 || r.Decisoes[0].Verbo != "descartar_cluster" {
		t.Fatalf("decisão não atravessou o socket: %+v", r.Decisoes)
	}
	if r.Decisoes[0].Cluster == nil || *r.Decisoes[0].Cluster != 1 {
		t.Errorf("o índice do cluster se perdeu: %+v", r.Decisoes[0])
	}
	if r.Nota == "" {
		t.Error("a nota se perdeu no caminho")
	}

	ruim, _ := json.Marshal(PedidoGate{ID: "2", Gate: "g9-inventado", Payload: json.RawMessage(`{}`)})
	if _, err := c.Write(append(ruim, '\n')); err != nil {
		t.Fatal(err)
	}
	if !sc.Scan() {
		t.Fatal("o auditor caiu com um gate inventado")
	}
	var r2 RespostaGate
	_ = json.Unmarshal(sc.Bytes(), &r2)
	if r2.OK || r2.Err == "" {
		t.Fatalf("gate inventado devia falhar com motivo: %+v", r2)
	}

	parar()
	select {
	case err := <-pronto:
		if err != nil {
			t.Fatalf("Servir devolveu erro ao encerrar: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Servir não encerrou com o contexto")
	}
}

func conectar(t *testing.T, sock string) net.Conn {
	t.Helper()
	prazo := time.Now().Add(5 * time.Second)
	for {
		c, err := net.Dial("unix", sock)
		if err == nil {
			return c
		}
		if time.Now().After(prazo) {
			t.Fatalf("o socket não subiu: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
