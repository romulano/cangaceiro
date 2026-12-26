package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

var browserSeq uint64

type Browser struct {
	Image        string
	WorkDir      string
	ModulesDir   string
	BrowsersPath string
	ProxyURL     string
	Network      string
	DockerPath   string
	MaxTimeout   time.Duration
	MaxOutput    int
}

type browserArgs struct {
	URL            string `json:"url"`
	Script         string `json:"script"`
	WaitFor        string `json:"wait_for"`
	Screenshot     bool   `json:"screenshot"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

func (b *Browser) Name() string { return "browser" }

func (b *Browser) Description() string {
	return "Abre um NAVEGADOR real (Chromium headless via Playwright, em Docker) e devolve o resultado em JSON. " +
		"Use SÓ quando precisar de um navegador de verdade: páginas que montam conteúdo por JavaScript (SPA), " +
		"fluxos com clique/preenchimento/execução de JS no DOM, ou screenshot como evidência — para HTML estático " +
		"e APIs prefira http_request/bash. Passe 'url' para abrir uma página (devolve status, título e HTML) e/ou " +
		"'script' com o corpo de uma função async JS onde 'page', 'context', 'browser' e 'out' já existem (use await; " +
		"escreva resultados em out.xxx). 'screenshot:true' salva um PNG no diretório de trabalho (abra com read_file). " +
		"A saída de rede é a MESMA da tarefa (proxy/VPN); só alcança alvos dentro do escopo autorizado."
}

func (b *Browser) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "url": {"type": "string", "description": "Página a abrir primeiro (http/https dentro do escopo). Opcional se 'script' já navega."},
    "script": {"type": "string", "description": "Corpo de uma função async JS do Playwright. Variáveis já no escopo: page, context, browser, out (objeto de saída). Ex.: await page.fill('#email','a@alvo-c.lab'); await page.click('button'); out.html = await page.content();"},
    "wait_for": {"type": "string", "description": "Opcional: um seletor CSS a aguardar, ou um número de milissegundos a esperar após navegar."},
    "screenshot": {"type": "boolean", "description": "Se true, salva um screenshot PNG (fullPage) no diretório de trabalho e devolve o caminho em out.screenshot."},
    "timeout_seconds": {"type": "integer", "description": "Tempo máximo total em segundos (opcional; padrão 90)."}
  }
}`)
}

func (b *Browser) harness(a browserArgs) string {
	navMS := 45000
	esc := func(s string) string { x, _ := json.Marshal(s); return string(x) }

	var steps strings.Builder
	if strings.TrimSpace(a.URL) != "" {
		fmt.Fprintf(&steps, "    { const _r = await page.goto(%s, { waitUntil: 'domcontentloaded', timeout: %d }); out.status = _r ? _r.status() : null; out.final_url = page.url(); }\n", esc(a.URL), navMS)
	}
	if w := strings.TrimSpace(a.WaitFor); w != "" {
		if n, err := strconv.Atoi(w); err == nil && n >= 0 {
			fmt.Fprintf(&steps, "    await page.waitForTimeout(%d);\n", n)
		} else {
			fmt.Fprintf(&steps, "    await page.waitForSelector(%s, { timeout: 20000 });\n", esc(w))
		}
	}
	if s := strings.TrimSpace(a.Script); s != "" {
		steps.WriteString("    // --- script do agente ---\n")
		steps.WriteString(s)
		steps.WriteString("\n    // --- fim do script ---\n")
	} else if strings.TrimSpace(a.URL) != "" {
		steps.WriteString("    out.title = await page.title();\n")
		steps.WriteString("    { const _h = await page.content(); out.html = _h.length > 20000 ? _h.slice(0,20000) + '\\n...[html truncado]' : _h; }\n")
	}
	if a.Screenshot {
		steps.WriteString("    { const _p = (process.env.PW_OUT || '.') + '/shot-' + Date.now() + '.png'; await page.screenshot({ path: _p, fullPage: true }); out.screenshot = _p.replace(/^.*\\//,''); }\n")
	}

	return `const { chromium } = require('playwright');
const PROXY = process.env.PW_PROXY || '';
(async () => {
  const launchOpts = { args: ['--no-sandbox', '--disable-dev-shm-usage'] };
  if (PROXY) launchOpts.proxy = { server: PROXY };
  const browser = await chromium.launch(launchOpts);
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await context.newPage();
  const logs = [];
  page.on('console', m => logs.push('[console] ' + m.type() + ': ' + m.text()));
  page.on('pageerror', e => logs.push('[pageerror] ' + e.message));
  const out = {};
  try {
` + steps.String() + `  } catch (e) {
    out.error = String((e && e.stack) || e);
  } finally {
    try { await browser.close(); } catch (_) {}
  }
  if (logs.length) out.console = logs.slice(-50);
  process.stdout.write(JSON.stringify(out, null, 2));
})();
`
}

func (b *Browser) Run(ctx context.Context, raw json.RawMessage) (string, error) {
	var a browserArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("argumentos inválidos: %w", err)
	}
	if strings.TrimSpace(a.URL) == "" && strings.TrimSpace(a.Script) == "" {
		return "", fmt.Errorf("informe 'url' e/ou 'script'")
	}
	if strings.TrimSpace(b.WorkDir) == "" {
		return "", fmt.Errorf("browser sem diretório de trabalho configurado")
	}

	timeout := 90 * time.Second
	if a.TimeoutSeconds > 0 {
		timeout = time.Duration(a.TimeoutSeconds) * time.Second
	}
	if b.MaxTimeout > 0 && timeout > b.MaxTimeout {
		timeout = b.MaxTimeout
	}

	dir := filepath.Join(b.WorkDir, ".browser")
	if err := os.MkdirAll(dir, 0o777); err != nil {
		return "", fmt.Errorf("não criei %s: %w", dir, err)
	}
	scriptPath := filepath.Join(dir, "run-"+strconv.FormatInt(time.Now().UnixNano(), 36)+".js")
	if err := os.WriteFile(scriptPath, []byte(b.harness(a)), 0o644); err != nil {
		return "", fmt.Errorf("não gravei o script: %w", err)
	}
	defer os.Remove(scriptPath)
	inContainer := "/work/.browser/" + filepath.Base(scriptPath)

	docker := b.DockerPath
	if docker == "" {
		docker = "docker"
	}
	network := b.Network
	if network == "" {
		network = "host"
	}
	image := b.Image
	if image == "" {
		image = "mcr.microsoft.com/playwright:v1.65.1-noble"
	}

	cctx, cancel := context.WithTimeout(ctx, timeout+10*time.Second)
	defer cancel()

	browsersPath := b.BrowsersPath
	if browsersPath == "" {
		browsersPath = "/ms-playwright"
	}
	name := fmt.Sprintf("cangaceiro-pw-%d-%d", os.Getpid(), atomic.AddUint64(&browserSeq, 1))
	args := []string{
		"run", "--rm", "--name", name, "--pull=never",
		"--network", network,
		"-v", b.WorkDir + ":/work",
		"-w", "/work",
		"-e", "PW_OUT=/work",
		"-e", "PLAYWRIGHT_BROWSERS_PATH=" + browsersPath,
	}
	if strings.TrimSpace(b.ModulesDir) != "" {
		args = append(args,
			"-v", b.ModulesDir+":/opt/pw/node_modules:ro",
			"-e", "NODE_PATH=/opt/pw/node_modules",
		)
	}
	if strings.TrimSpace(b.ProxyURL) != "" {
		args = append(args, "-e", "PW_PROXY="+b.ProxyURL)
	}
	args = append(args, image, "node", inContainer)

	cmd := exec.CommandContext(cctx, docker, args...)
	cmd.Dir = b.WorkDir
	// No cancelamento/timeout, matar o cliente `docker run` deixaria o container
	// órfão (o --rm é client-side). Mata o container pelo nome e depois o cliente.
	cmd.Cancel = func() error {
		kctx, kcancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer kcancel()
		_ = exec.CommandContext(kctx, docker, "kill", name).Run()
		if cmd.Process != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
	cmd.WaitDelay = 10 * time.Second

	max := b.MaxOutput
	if max <= 0 {
		max = 64 * 1024
	}
	// Captura com teto de memória (ver cappedWriter em bash.go), em vez de
	// CombinedOutput sem limite.
	cw := &cappedWriter{limit: max}
	cmd.Stdout = cw
	cmd.Stderr = cw
	runErr := cmd.Run()
	text := string(cw.buf)
	truncated := cw.dropped
	if len(text) > max {
		text = text[:max]
		truncated = true
	}
	if truncated {
		text += fmt.Sprintf("\n...[saída truncada em %d bytes]", max)
	}

	if cctx.Err() == context.DeadlineExceeded {
		return text + fmt.Sprintf("\n...[browser interrompido: estourou o tempo de %s]", timeout), nil
	}
	if runErr != nil {
		if strings.TrimSpace(text) == "" {
			text = "(sem saída)"
		}
		return text + fmt.Sprintf("\n[browser/docker falhou: %v — confirme que o Docker e a imagem %s estão disponíveis]", runErr, image), nil
	}
	if strings.TrimSpace(text) == "" {
		text = "(sem saída)"
	}
	return text, nil
}
