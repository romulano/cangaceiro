package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const ajuda = `vigia — supervisiona uma corrida do ctfmotor e a retoma quando ela morre

  vigia -out <pasta> [opções] -- <argumentos do ctfmotor>

  vigia -out ctf-01 -- 172.20.2.67 -ia -ia-executar
  vigia -out ctf-01 -prazo 8h -tentativas 5 -- 172.20.2.67 -ia -budget 1h
  vigia -out site -prazo 2h -- https://alvo.lab -ia -perguntas-espera 10m

opções
  -out <pasta>      pasta da corrida (obrigatória). É passada ao motor como
                    -out e é o que o -retomar reaproveita. Os argumentos do
                    motor NÃO podem trazer -out, -ctf nem -trainer: duas fontes
                    para o mesmo caminho divergiriam no primeiro crash
  -prazo <dur>      tempo total desta supervisão, somando todas as tentativas.
                    Vencido, o vigia PEDE ao motor que termine (SIGINT, que é o
                    caminho pelo qual ele escreve o relatório) e espera. Vazio =
                    sem prazo próprio; quem manda no tempo é o -budget do motor
  -tentativas <n>   quantas vezes relançar depois de um crash (padrão 3)
  -graca <dur>      quanto esperar o motor terminar sozinho depois do SIGINT
                    antes de matá-lo (padrão 90s). Ele escreve trilha, base de
                    fatos e relatório nesse intervalo
  -motor <caminho>  binário do ctfmotor (padrão: ctfmotor ao lado deste, ou o
                    que estiver no PATH)
  -v                também imprime o diário no stderr

o diário
  Toda decisão vai para <out>/vigia.ndjson, uma linha por evento: início de
  tentativa, crash com o código de saída, relance, desistência, prazo vencido.
  Sem isso, uma corrida retomada três vezes chegaria ao relatório como se tivesse
  sido uma só — e o relatório não poderia explicar os buracos de tempo.
`

const pisoDeVidaCurta = time.Minute

type vigia struct {
	out        string
	motor      string
	argsMotor  []string
	prazo      time.Duration
	tentativas int
	graca      time.Duration
	verboso    bool

	esperaCurta time.Duration

	diario           *os.File
	pedidoDoOperador atomic.Bool
}

func main() {
	v, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "vigia: %v\n\n%s", err, ajuda)
		os.Exit(2)
	}
	os.Exit(v.rodar())
}

func parseArgs(argv []string) (*vigia, error) {
	v := &vigia{tentativas: 3, graca: 90 * time.Second, esperaCurta: 10 * time.Second}
	prox := func(i *int, nome string) (string, error) {
		*i++
		if *i >= len(argv) {
			return "", fmt.Errorf("%s exige um valor", nome)
		}
		return argv[*i], nil
	}
	i := 0
	for ; i < len(argv); i++ {
		a := argv[i]
		if a == "--" {
			i++
			break
		}
		var err error
		switch a {
		case "-h", "--help", "-ajuda":
			fmt.Print(ajuda)
			os.Exit(0)
		case "-out":
			v.out, err = prox(&i, a)
		case "-motor":
			v.motor, err = prox(&i, a)
		case "-prazo":
			v.prazo, err = duracaoDe(&i, a, prox)
		case "-graca":
			v.graca, err = duracaoDe(&i, a, prox)
		case "-tentativas":
			var s string
			if s, err = prox(&i, a); err == nil {
				if _, e := fmt.Sscanf(s, "%d", &v.tentativas); e != nil || v.tentativas < 0 {
					err = fmt.Errorf("-tentativas espera um inteiro >= 0, veio %q", s)
				}
			}
		case "-v":
			v.verboso = true
		default:
			return nil, fmt.Errorf("opção %q desconhecida — os argumentos do motor vão DEPOIS de `--`", a)
		}
		if err != nil {
			return nil, err
		}
	}
	v.argsMotor = argv[i:]
	if strings.TrimSpace(v.out) == "" {
		return nil, errors.New("-out é obrigatório: é a pasta que o -retomar reaproveita")
	}
	if len(v.argsMotor) == 0 {
		return nil, errors.New("falta o alvo: `vigia -out ctf-01 -- 172.20.2.67 -ia`")
	}
	if conflito := conflitoDePasta(v.argsMotor); conflito != "" {
		return nil, fmt.Errorf("os argumentos do motor trazem %s, e o vigia já define a pasta com -out: "+
			"duas fontes para o mesmo caminho divergiriam no primeiro crash. Use só -out", conflito)
	}
	if strings.TrimSpace(v.motor) == "" {
		v.motor = acharMotor()
	}
	return v, nil
}

func duracaoDe(i *int, nome string, prox func(*int, string) (string, error)) (time.Duration, error) {
	s, err := prox(i, nome)
	if err != nil {
		return 0, err
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("%s inválido: %q não é uma duração (use 30s, 10m, 8h)", nome, s)
	}
	if d <= 0 {
		return 0, fmt.Errorf("%s tem de ser positivo, veio %q", nome, s)
	}
	return d, nil
}

func conflitoDePasta(args []string) string {
	for _, a := range args {
		switch a {
		case "-out", "-ctf", "-trainer":
			return a
		}
	}
	return ""
}

func acharMotor() string {
	if exe, err := os.Executable(); err == nil {
		cand := filepath.Join(filepath.Dir(filepath.Dir(exe)), "ctfmotor", "ctfmotor")
		if st, err := os.Stat(cand); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return cand
		}
	}
	return "ctfmotor"
}

func (v *vigia) rodar() int {
	if err := os.MkdirAll(v.out, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "vigia: criando %s: %v\n", v.out, err)
		return 1
	}
	f, err := os.OpenFile(filepath.Join(v.out, "vigia.ndjson"),
		os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		fmt.Fprintf(os.Stderr, "vigia: abrindo o diário: %v\n", err)
		return 1
	}
	v.diario = f
	defer f.Close()

	sinais := make(chan os.Signal, 2)
	signal.Notify(sinais, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sinais)

	inicio := time.Now()
	v.anotar("vigia.inicio", map[string]any{
		"motor": v.motor, "args": v.argsMotor, "out": v.out,
		"prazo": dur(v.prazo), "tentativas": v.tentativas, "graca": dur(v.graca),
	})

	for tent := 0; ; tent++ {
		sobra := v.sobraDePrazo(inicio)
		if v.prazo > 0 && sobra <= 0 {
			v.anotar("vigia.prazo", map[string]any{
				"porque": "o prazo acabou antes desta tentativa", "tentativa": tent + 1})
			return 0
		}
		retomando := tent > 0 && v.temLogs()
		res := v.umaTentativa(tent+1, retomando, sinais, sobra)

		switch {
		case res.operador:
			v.anotar("vigia.fim", map[string]any{
				"porque":     "parada pedida por quem opera — o motor recebeu o sinal e escreveu o relatório",
				"tentativas": tent + 1})
			return 130
		case res.prazo:
			v.anotar("vigia.fim", map[string]any{
				"porque":     "prazo da supervisão vencido; o motor terminou e escreveu o relatório",
				"tentativas": tent + 1})
			return 0
		case res.err == nil:
			v.anotar("vigia.fim", map[string]any{
				"porque":     "o motor terminou por conta própria (ponto fixo, objetivo ou orçamento)",
				"tentativas": tent + 1})
			return 0
		}

		v.anotar("vigia.crash", map[string]any{
			"tentativa": tent + 1, "erro": res.err.Error(),
			"saida": res.code, "viveu": dur(res.durou),
			"retomavel": v.temLogs(),
		})
		if tent+1 > v.tentativas {
			v.anotar("vigia.desistiu", map[string]any{
				"porque":     fmt.Sprintf("já relancei %d vez(es) e o motor voltou a morrer", v.tentativas),
				"tentativas": tent + 1,
			})
			return 1
		}
		espera := v.esperaAntesDeRelancar(tent, res.durou)
		if v.prazo > 0 && v.sobraDePrazo(inicio) <= espera {
			v.anotar("vigia.prazo", map[string]any{
				"porque": "o prazo não cabe nem a espera antes do relance"})
			return 1
		}
		v.anotar("vigia.relanca", map[string]any{
			"em": dur(espera), "proxima": tent + 2,
			"com_retomar": v.temLogs(),
		})
		if !v.dormir(espera, sinais) {
			v.anotar("vigia.fim", map[string]any{"porque": "parada pedida durante a espera"})
			return 130
		}
	}
}

func (v *vigia) esperaAntesDeRelancar(tent int, durou time.Duration) time.Duration {
	if durou >= pisoDeVidaCurta {
		return 2 * time.Second
	}
	d := v.esperaCurta
	if d <= 0 {
		d = 10 * time.Second
	}
	teto := 2 * time.Minute
	for i := 0; i < tent && d < teto; i++ {
		d *= 2
	}
	return d
}

func (v *vigia) sobraDePrazo(inicio time.Time) time.Duration {
	if v.prazo <= 0 {
		return 0
	}
	return v.prazo - time.Since(inicio)
}

func (v *vigia) temLogs() bool {
	ents, err := os.ReadDir(filepath.Join(v.out, "logs"))
	if err != nil {
		return false
	}
	for _, e := range ents {
		if !e.IsDir() {
			return true
		}
	}
	return false
}

type resultado struct {
	err      error
	code     int
	durou    time.Duration
	operador bool
	prazo    bool
}

func (v *vigia) umaTentativa(n int, retomando bool, sinais <-chan os.Signal, sobra time.Duration) resultado {
	args := append([]string{}, v.argsMotor...)
	args = append(args, "-out", v.out)
	if retomando {
		args = append(args, "-retomar", v.out)
	}
	v.anotar("vigia.tentativa", map[string]any{
		"n": n, "retomar": retomando, "argv": append([]string{v.motor}, args...),
	})

	cmd := exec.Command(v.motor, args...)
	cmd.Stdout, cmd.Stderr, cmd.Stdin = os.Stdout, os.Stderr, os.Stdin
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	inicio := time.Now()
	if err := cmd.Start(); err != nil {
		return resultado{err: fmt.Errorf("subindo o motor: %w", err), durou: time.Since(inicio)}
	}
	pgid := cmd.Process.Pid

	fim := make(chan error, 1)
	go func() { fim <- cmd.Wait() }()

	var prazoCh <-chan time.Time
	if sobra > 0 {
		t := time.NewTimer(sobra)
		defer t.Stop()
		prazoCh = t.C
	}

	for {
		select {
		case err := <-fim:
			return resultado{err: err, code: cmd.ProcessState.ExitCode(), durou: time.Since(inicio)}

		case <-sinais:
			v.pedidoDoOperador.Store(true)
			v.anotar("vigia.sinal", map[string]any{
				"porque": "parada pedida por quem opera; repassando ao motor e esperando o relatório",
				"graca":  dur(v.graca)})
			v.terminar(pgid, fim)
			return resultado{operador: true, durou: time.Since(inicio)}

		case <-prazoCh:
			v.anotar("vigia.prazo", map[string]any{
				"porque": "prazo da supervisão vencido; pedindo ao motor que termine",
				"graca":  dur(v.graca)})
			v.terminar(pgid, fim)
			return resultado{prazo: true, durou: time.Since(inicio)}
		}
	}
}

func (v *vigia) terminar(pgid int, fim <-chan error) {
	_ = syscall.Kill(-pgid, syscall.SIGINT)
	select {
	case <-fim:
		return
	case <-time.After(v.graca):
	}
	v.anotar("vigia.mata", map[string]any{
		"porque": fmt.Sprintf("o motor não terminou em %s depois do pedido", dur(v.graca))})
	_ = syscall.Kill(-pgid, syscall.SIGKILL)
	<-fim
}

func (v *vigia) dormir(d time.Duration, sinais <-chan os.Signal) bool {
	if d <= 0 {
		return true
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-sinais:
		v.pedidoDoOperador.Store(true)
		return false
	}
}

func (v *vigia) anotar(kind string, m map[string]any) {
	if m == nil {
		m = map[string]any{}
	}
	m["kind"] = kind
	m["tool"] = "vigia"
	m["ts"] = time.Now().Format(time.RFC3339)
	b, err := json.Marshal(m)
	if err != nil {
		return
	}
	if v.diario != nil {
		_, _ = v.diario.Write(append(b, '\n'))
	}
	if v.verboso {
		fmt.Fprintf(os.Stderr, "[vigia] %s\n", b)
	} else if porque, ok := m["porque"].(string); ok {
		fmt.Fprintf(os.Stderr, "\n[vigia] %s: %s\n", kind, porque)
	}
}

func dur(d time.Duration) string {
	if d <= 0 {
		return ""
	}
	return d.Round(time.Second).String()
}
