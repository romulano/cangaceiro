package main

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
)

var usuariosComuns = []string{
	"admin", "administrator", "administrador", "adm", "root", "user", "usuario",
	"suporte", "support", "test", "teste", "guest", "convidado", "demo", "dev",
	"webmaster", "sysadmin", "operador", "manager", "gerente", "atendimento",
	"financeiro", "helpdesk", "ti", "info", "cliente", "aluno", "professor",
	"service", "sa",
}

var senhasSemente = []string{
	"admin", "password", "123456", "admin123", "12345678", "123456789", "senha",
	"senha123", "1234", "12345", "root", "toor", "P@ssw0rd", "Password1",
	"password123", "qwerty", "letmein", "welcome", "abc123", "111111", "teste",
	"test", "guest", "changeme", "mudar123", "secret", "master", "1q2w3e4r",
	"admin@123", "adminadmin", "iloveyou", "sunshine", "monkey", "dragon",
	"flag", "ctf",
}

func derivadasDe(usuario string) []string {
	u := usuario
	if i := strings.IndexByte(u, '@'); i > 0 {
		u = u[:i]
	}
	if u == "" {
		return nil
	}
	cap := strings.ToUpper(u[:1]) + u[1:]
	return []string{u, u + "123", u + "1234", u + "@123", u + "2024", u + "2025", cap + "123", cap + "@123"}
}

var caminhosLogin = []string{
	"/login", "/login.php", "/login.html", "/login/", "/signin", "/sign-in",
	"/entrar", "/acesso", "/auth/login", "/user/login", "/users/sign_in",
	"/accounts/login/", "/admin", "/admin/", "/admin/login", "/admin/login.php",
	"/admin/index.php", "/administrator/", "/wp-login.php", "/painel", "/painel/login",
	"/portal", "/portal/login", "/dashboard", "/manager/html", "/index.php",
}

var chavesAPI = [][2]string{
	{"username", "password"}, {"email", "password"}, {"user", "password"},
	{"login", "password"}, {"usuario", "senha"}, {"email", "senha"},
	{"user", "pass"}, {"username", "passwd"},
}

var frasesErro = []string{
	"credenciais inválidas", "credencial inválida", "credenciais invalidas",
	"usuário ou senha", "usuario ou senha", "senha incorreta", "senha inválida",
	"login inválido", "login invalido", "dados incorretos", "acesso negado",
	"não autorizado", "nao autorizado", "tente novamente",
	"invalid credentials", "invalid username", "invalid password", "invalid login",
	"incorrect password", "incorrect username", "wrong password", "bad credentials",
	"authentication failed", "login failed", "access denied", "unauthorized",
	"user not found", "no account", "try again",
	"usuario o contraseña", "contraseña incorrecta",
}

func caminhoRockyou() string {
	rel := filepath.Join("Passwords", "Leaked-Databases", "rockyou.txt")
	var cand []string
	if s := os.Getenv("SECLISTS"); s != "" {
		cand = append(cand, filepath.Join(s, rel))
	}
	var raizes []string
	if wd, err := os.Getwd(); err == nil {
		raizes = append(raizes, wd)
	}
	if exe, err := os.Executable(); err == nil {
		raizes = append(raizes, filepath.Dir(exe))
	}
	for _, r := range raizes {
		d := r
		for i := 0; i < 5; i++ {
			cand = append(cand, filepath.Join(d, "seclists", rel), filepath.Join(d, "SecLists", rel))
			p := filepath.Dir(d)
			if p == d {
				break
			}
			d = p
		}
	}
	cand = append(cand,
		filepath.Join("/usr/share/seclists", rel),
		filepath.Join("/usr/share/SecLists", rel),
		filepath.Join("/opt/seclists", rel),
		filepath.Join("/opt/SecLists", rel),
		"/usr/share/wordlists/rockyou.txt",
	)
	for _, c := range cand {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}

func lerLista(caminho string, limite int) ([]string, error) {
	fh, err := os.Open(caminho)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	var out []string
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		l := strings.TrimRight(sc.Text(), "\r\n")
		if l == "" {
			continue
		}
		out = append(out, l)
		if limite > 0 && len(out) >= limite {
			break
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
