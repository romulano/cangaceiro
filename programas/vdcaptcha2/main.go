package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	maxBody    = 2 << 20
	snippetLen = 400
)

var codes = []string{"1234", "abcd", "0000", "", "test"}

type cookie struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type captchaEvent struct {
	Type        string   `json:"type"`
	URL         string   `json:"url"`
	Status      int      `json:"status,omitempty"`
	ContentType string   `json:"content_type,omitempty"`
	Length      int      `json:"length"`
	Cookies     []cookie `json:"cookies"`
	Error       string   `json:"error,omitempty"`
}

type attemptEvent struct {
	Type     string   `json:"type"`
	URL      string   `json:"url"`
	Code     string   `json:"code"`
	Status   int      `json:"status,omitempty"`
	Location string   `json:"location"`
	Length   int      `json:"length"`
	Body     string   `json:"body"`
	Cookies  []cookie `json:"cookies"`
	Error    string   `json:"error,omitempty"`
}

func usageError(msg string) {
	fmt.Fprintf(os.Stderr, "erro: %s\n\n", msg)
	flag.Usage()
	os.Exit(2)
}

func jarCookies(jar http.CookieJar, u *url.URL) []cookie {
	out := []cookie{}
	for _, c := range jar.Cookies(u) {
		out = append(out, cookie{c.Name, c.Value})
	}
	return out
}

func printCookies(cs []cookie) {
	if len(cs) == 0 {
		fmt.Println("    cookies:  (nenhum)")
		return
	}
	for _, c := range cs {
		fmt.Printf("    cookie:   %s=%s\n", c.Name, c.Value)
	}
}

// do envia a requisição e lê o corpo (limitado a maxBody).
// A resposta pode ser não nula mesmo com erro de leitura do corpo.
func do(client *http.Client, req *http.Request) (*http.Response, []byte, error) {
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	return resp, body, err
}

func main() {
	base := flag.String("base", "", "URL base do SeaCMS, http ou https (obrigatória)")
	timeout := flag.Duration("timeout", 10*time.Second, "timeout de cada requisição")
	jsonOut := flag.Bool("json", false, "imprime NDJSON (um objeto JSON por linha)")
	flag.Usage = func() {
		w := flag.CommandLine.Output()
		fmt.Fprintln(w, "vdcaptcha2 - diagnóstico do captcha de login do SeaCMS (somente uso AUTORIZADO)")
		fmt.Fprintln(w, "\nUso:\n  vdcaptcha2 -base URL [-timeout 10s] [-json]\n\nFlags:")
		flag.PrintDefaults()
		fmt.Fprintln(w, "\nExemplo:\n  vdcaptcha2 -base http://alvo.exemplo -json")
	}
	flag.Parse()

	if flag.NArg() > 0 {
		usageError("argumento inesperado: " + flag.Arg(0))
	}
	if *base == "" {
		usageError("informe o alvo com -base")
	}
	if *timeout <= 0 {
		usageError("-timeout deve ser maior que zero")
	}
	root := strings.TrimRight(*base, "/")
	u, err := url.Parse(root + "/")
	if err != nil {
		usageError("-base inválida: " + err.Error())
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" {
		usageError("-base deve ser uma URL http(s) sem query nem fragmento")
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "erro ao criar cookiejar:", err)
		os.Exit(1)
	}
	client := &http.Client{
		Jar:     jar,
		Timeout: *timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)

	cap := captchaEvent{Type: "captcha", URL: root + "/include/vdimgck.php"}
	req, err := http.NewRequest(http.MethodGet, cap.URL, nil)
	if err != nil {
		usageError(err.Error())
	}
	resp, body, err := do(client, req)
	if resp != nil {
		cap.Status = resp.StatusCode
		cap.ContentType = resp.Header.Get("Content-Type")
	}
	if err != nil {
		cap.Error = err.Error()
	}
	cap.Length = len(body)
	cap.Cookies = jarCookies(jar, u)
	if *jsonOut {
		enc.Encode(cap)
	} else {
		fmt.Printf("[*] GET %s\n", cap.URL)
		if cap.Error != "" {
			fmt.Printf("    erro:     %s\n", cap.Error)
		}
		if resp != nil {
			fmt.Printf("    status:   %d\n    tipo:     %q\n    tamanho:  %d bytes\n", cap.Status, cap.ContentType, cap.Length)
		}
		printCookies(cap.Cookies)
	}

	for _, code := range codes {
		ev := attemptEvent{Type: "attempt", URL: root + "/login.php", Code: code}
		form := url.Values{
			"dopost":   {"login"},
			"userid":   {"admin"},
			"pwd":      {"admin"},
			"validate": {code},
		}
		req, err := http.NewRequest(http.MethodPost, ev.URL, strings.NewReader(form.Encode()))
		if err != nil {
			usageError(err.Error())
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, body, err := do(client, req)
		if resp != nil {
			ev.Status = resp.StatusCode
			ev.Location = resp.Header.Get("Location")
		}
		if err != nil {
			ev.Error = err.Error()
		}
		ev.Length = len(body)
		ev.Body = string(body[:min(len(body), snippetLen)])
		ev.Cookies = jarCookies(jar, u)

		if *jsonOut {
			enc.Encode(ev)
			continue
		}
		fmt.Printf("\n[*] POST %s validate=%q\n", ev.URL, code)
		if ev.Error != "" {
			fmt.Printf("    erro:     %s\n", ev.Error)
		}
		if resp != nil {
			fmt.Printf("    status:   %d\n    location: %q\n    tamanho:  %d bytes\n    corpo:    %q\n", ev.Status, ev.Location, ev.Length, ev.Body)
		}
		printCookies(ev.Cookies)
	}
}
