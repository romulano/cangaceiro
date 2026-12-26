package main

import (
	"bufio"
	"bytes"
	"sync"
	"testing"
)

// TestHumanoConcorrente trava a corrida de dados: no -aspa vários workers chamam
// humano() ao mesmo tempo, então ela precisa escrever e dar flush no writer
// global sob o mesmo mutex de emite(). Rode com -race.
func TestHumanoConcorrente(t *testing.T) {
	var buf bytes.Buffer
	saida = bufio.NewWriter(&buf)
	usaJSON = false

	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			humano("linha %d\n", n)
		}(i)
	}
	wg.Wait()

	mu.Lock()
	saida.Flush()
	mu.Unlock()
}
