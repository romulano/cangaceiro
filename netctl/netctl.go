package netctl

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"cangaceiro/proxy"
	"cangaceiro/store"
)

func emit(out io.Writer, format string, a ...any) {
	if out == nil {
		return
	}
	msg := strings.TrimRight(fmt.Sprintf(format, a...), "\n")
	msg = strings.ReplaceAll(msg, "\n", " ⏎ ")
	fmt.Fprintf(out, "\033[36m[rede]\033[0m %s\n", msg)
}

func ResolveProxy(cfg store.ProxyConfig, out io.Writer) (*url.URL, error) {
	raw := strings.TrimSpace(cfg.URL)
	if raw == "" {
		return nil, fmt.Errorf("proxy sem URL")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		label := strings.TrimSpace(cfg.Name)
		if label == "" {
			label = cfg.ID
		}
		return nil, fmt.Errorf("URL de proxy inválida (proxy %q)", label)
	}
	emit(out, "verificando proxy %s (%s)…", u.Host, u.Scheme)
	if err := proxy.Probe(u, 8*time.Second); err == nil {
		emit(out, "✓ proxy %s ok", u.Host)
		return u, nil
	} else if (u.Scheme == "socks5" || u.Scheme == "socks5h") && cfg.HTTPFallback {
		hv := proxy.HTTPVariant(u)
		emit(out, "SOCKS5 falhou (%v); tentando HTTP (fallback autorizado)…", err)
		if e2 := proxy.Probe(hv, 8*time.Second); e2 == nil {
			emit(out, "✓ proxy via HTTP ok")
			return hv, nil
		} else {
			return nil, fmt.Errorf("proxy indisponível: socks5=%v; http=%v", err, e2)
		}
	} else {
		return nil, fmt.Errorf("proxy indisponível: %v", err)
	}
}

func vpnCmd(ctx context.Context, cfg store.VPNConfig, command string, timeout time.Duration) (string, error) {
	if strings.TrimSpace(cfg.Dir) == "" {
		return "", fmt.Errorf("VPN sem diretório configurado")
	}
	if strings.TrimSpace(command) == "" {
		return "", fmt.Errorf("comando de VPN vazio")
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, "bash", "-lc", command)
	cmd.Dir = cfg.Dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 10 * time.Second
	out, err := cmd.CombinedOutput()
	if cctx.Err() == context.DeadlineExceeded {
		return string(out), fmt.Errorf("tempo esgotado (%s)", timeout)
	}
	return string(out), err
}

func VPNUp(ctx context.Context, cfg store.VPNConfig, out io.Writer) (started bool, err error) {
	cfg.Defaults()
	if st, serr := vpnCmd(ctx, cfg, cfg.StatusCmd, 20*time.Second); serr == nil {
		emit(out, "✓ VPN já no ar — reusando (não vou subir nem derrubar): %s", oneLine(st))
		return false, nil
	}
	emit(out, "subindo VPN %q…", vpnLabel(cfg))
	log, uerr := vpnCmd(ctx, cfg, cfg.UpCmd, 3*time.Minute)
	if uerr != nil {
		emit(out, "✗ VPN não subiu: %s", firstLine(log, uerr))
		return false, fmt.Errorf("vpn up falhou: %v: %s", uerr, lastLine(log))
	}
	st, serr := vpnCmd(ctx, cfg, cfg.StatusCmd, 20*time.Second)
	if serr != nil {
		emit(out, "✗ VPN subiu mas o estado não confirmou: %s", firstLine(st, serr))
		return true, fmt.Errorf("vpn up não confirmou o túnel (status falhou): %v: %s", serr, lastLine(st))
	}
	emit(out, "✓ VPN no ar — %s", oneLine(st))
	return true, nil
}

func VPNDown(ctx context.Context, cfg store.VPNConfig, out io.Writer) {
	cfg.Defaults()
	emit(out, "derrubando VPN %q…", vpnLabel(cfg))
	if log, err := vpnCmd(ctx, cfg, cfg.DownCmd, 60*time.Second); err != nil {
		emit(out, "aviso: ao derrubar a VPN: %s", firstLine(log, err))
	} else {
		emit(out, "✓ VPN desligada")
	}
}

func VPNStatus(ctx context.Context, cfg store.VPNConfig) (string, error) {
	cfg.Defaults()
	out, err := vpnCmd(ctx, cfg, cfg.StatusCmd, 30*time.Second)
	return out, err
}

func vpnLabel(cfg store.VPNConfig) string {
	if strings.TrimSpace(cfg.Name) != "" {
		return cfg.Name
	}
	return cfg.Dir
}

func oneLine(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\n", " · ")
	if len(s) > 180 {
		s = s[:179] + "…"
	}
	return s
}

func firstLine(log string, err error) string {
	for _, l := range strings.Split(log, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			if len(l) > 160 {
				l = l[:159] + "…"
			}
			return l
		}
	}
	if err != nil {
		return err.Error()
	}
	return "(sem saída)"
}

func lastLine(log string) string {
	lines := strings.Split(strings.TrimRight(log, "\n"), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if l := strings.TrimSpace(lines[i]); l != "" {
			return l
		}
	}
	return ""
}
