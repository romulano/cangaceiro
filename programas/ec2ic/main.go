package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"
)

const version = "1.0"

func hmacSHA256(k []byte, s string) []byte {
	h := hmac.New(sha256.New, k)
	h.Write([]byte(s))
	return h.Sum(nil)
}
func sha256hex(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func main() {
	var (
		region    = flag.String("region", env("AWS_DEFAULT_REGION", "us-east-1"), "região")
		key       = flag.String("key", os.Getenv("AWS_ACCESS_KEY_ID"), "access key id")
		secret    = flag.String("secret", os.Getenv("AWS_SECRET_ACCESS_KEY"), "secret access key")
		token     = flag.String("token", os.Getenv("AWS_SESSION_TOKEN"), "session token")
		instance  = flag.String("i", "", "instance-id (ex.: i-0ca1b6e4603d81ac6)")
		osuser    = flag.String("u", "", "usuário do SO alvo (ex.: gaia, ubuntu, root)")
		az        = flag.String("az", "", "availability zone (ex.: us-east-1a)")
		pubfile   = flag.String("pub", "", "arquivo da chave pública SSH a enviar")
		pubinline = flag.String("pubkey", "", "chave pública SSH literal (alternativa a -pub)")
		serial    = flag.Bool("serial", false, "usa o EC2 Serial Console em vez do Instance Connect SSH")
		_         = func() bool {
			flag.BoolVar(&jsonOut, "json", false, "NDJSON em stdout (ver ../EVENTOS.md)")
			return true
		}()
	)
	flag.Usage = usage
	flag.Parse()
	jsonBegin(os.Args[1:])
	falhar := func(msg string, cod int) {
		jsonEnd(false, msg)
		fmt.Fprintln(os.Stderr, "ec2ic: "+msg)
		os.Exit(cod)
	}

	if *key == "" || *secret == "" {
		falhar("faltam credenciais AWS (-key/-secret ou variáveis AWS_*)", 2)
	}
	if *instance == "" || *osuser == "" || *az == "" {
		usage()
		falhar("-i, -u e -az são obrigatórios", 2)
	}
	var pub string
	switch {
	case *pubinline != "":
		pub = strings.TrimSpace(*pubinline)
	case *pubfile != "":
		b, err := os.ReadFile(*pubfile)
		if err != nil {
			falhar(err.Error(), 1)
		}
		pub = strings.TrimSpace(string(b))
	default:
		falhar("informe -pub <arquivo> ou -pubkey <chave>", 2)
	}

	target := "AWSEC2InstanceConnectService.SendSSHPublicKey"
	body := map[string]string{
		"InstanceId":       *instance,
		"InstanceOSUser":   *osuser,
		"SSHPublicKey":     pub,
		"AvailabilityZone": *az,
	}
	if *serial {
		target = "AWSEC2InstanceConnectService.SendSerialConsoleSSHPublicKey"
		delete(body, "InstanceOSUser")
	}
	payload, _ := json.Marshal(body)

	host := "ec2-instance-connect." + *region + ".amazonaws.com"
	url := "https://" + host + "/"
	req, _ := http.NewRequest("POST", url, bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", target)

	signJSON(req, payload, *key, *secret, *token, *region, "ec2-instance-connect", host)

	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		falhar(err.Error(), 1)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if !jsonOut {
		fmt.Printf("HTTP %s\n%s\n", resp.Status, string(out))
	}
	if resp.StatusCode == 200 {
		fmt.Fprintf(os.Stderr, "\n[+] chave aceita — conecte JÁ (validade ~60s):\n    ssh -i <priv> %s@<ip>\n", *osuser)
		emit("finding", ev{"ftype": "ec2-instance-connect-aceito", "sev": "crit",
			"title":  "chave SSH empurrada para " + *instance + " como " + *osuser,
			"detail": "o EC2 Instance Connect aceitou a chave pública; ela vale por ~60 s",
			"alvo":   *instance,
			"cmds":   []string{"ssh -i <chave-privada> " + *osuser + "@<ip-da-instancia>"}})
		jsonEnd(true, "")
	} else {
		falhar(fmt.Sprintf("HTTP %s: %s", resp.Status, string(out)), 1)
	}
}

func signJSON(req *http.Request, payload []byte, key, secret, token, region, service, host string) {
	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	payloadHash := sha256hex(payload)

	req.Header.Set("Host", host)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if token != "" {
		req.Header.Set("X-Amz-Security-Token", token)
	}

	var names []string
	vals := map[string]string{}
	for k, v := range req.Header {
		lk := strings.ToLower(k)
		if lk == "authorization" || lk == "content-length" || lk == "user-agent" {
			continue
		}
		names = append(names, lk)
		vals[lk] = strings.TrimSpace(strings.Join(v, ","))
	}
	vals["host"] = host
	found := false
	for _, n := range names {
		if n == "host" {
			found = true
		}
	}
	if !found {
		names = append(names, "host")
	}
	sort.Strings(names)
	var ch strings.Builder
	for _, n := range names {
		ch.WriteString(n + ":" + vals[n] + "\n")
	}
	signed := strings.Join(names, ";")

	canonical := strings.Join([]string{"POST", "/", "", ch.String(), signed, payloadHash}, "\n")
	scope := dateStamp + "/" + region + "/" + service + "/aws4_request"
	sts := strings.Join([]string{"AWS4-HMAC-SHA256", amzDate, scope, sha256hex([]byte(canonical))}, "\n")

	k := hmacSHA256([]byte("AWS4"+secret), dateStamp)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, service)
	k = hmacSHA256(k, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(k, sts))
	req.Header.Set("Authorization", fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s", key, scope, signed, sig))
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func usage() {
	fmt.Fprintf(os.Stderr, `ec2ic %s — EC2 Instance Connect: envia chave pública SSH efêmera (SigV4)

USO
  ec2ic -i <instance-id> -u <os-user> -az <az> -pub <chave.pub>

CREDENCIAIS  -key/-secret/-token ou AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_SESSION_TOKEN

OPÇÕES
`, version)
	flag.PrintDefaults()
	fmt.Fprint(os.Stderr, `
EXEMPLOS
  ssh-keygen -t ed25519 -f /tmp/eic -N ''
  export AWS_ACCESS_KEY_ID=ASIA... AWS_SECRET_ACCESS_KEY=... AWS_SESSION_TOKEN=...
  ec2ic -i i-0ca1b6e4603d81ac6 -u gaia -az us-east-1a -pub /tmp/eic.pub
  ssh -i /tmp/eic gaia@<ip>          # dentro de ~60s
`)
}
