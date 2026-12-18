package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func (c *coletor) checarSUID() {
	raizes := []string{"/"}
	if c.rapido {
		raizes = []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin", "/opt"}
	}
	vistos := map[string]bool{}
	for _, raiz := range raizes {
		c.andar(raiz, vistos)
		if c.expirou() {
			if !jsonOut {
				os.Stderr.WriteString("[i] varredura de SUID interrompida pelo orçamento de tempo (-budget)\n")
			}
			c.add(Achado{FType: "privesc-suid-parcial", Sev: "info",
				Title:  "varredura de SUID incompleta",
				Detail: "o orçamento de tempo esgotou antes de andar o filesystem inteiro; rode de novo com -budget maior ou -fast",
				Fonte:  "privesc"})
			return
		}
	}
}

var pseudoFS = map[string]bool{
	"/proc": true, "/sys": true, "/dev": true, "/run": true,
	"/snap": true, "/var/lib/docker": true,
}

func (c *coletor) andar(raiz string, vistos map[string]bool) {
	_ = filepath.WalkDir(raiz, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if c.expirou() {
			return filepath.SkipAll
		}
		if d.IsDir() {
			if pseudoFS[p] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		mode := info.Mode()
		setuid := mode&os.ModeSetuid != 0
		setgid := mode&os.ModeSetgid != 0
		if !setuid && !setgid {
			return nil
		}
		nome := filepath.Base(p)
		if vistos[nome] {
			return nil
		}
		vistos[nome] = true

		donoRoot := false
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			donoRoot = st.Uid == 0
		}

		tecs := c.gtfo.tecnicasSuid(p)
		bit := "setuid"
		if !setuid {
			bit = "setgid"
		}

		var (
			sev   string
			det   = bit + " em " + p
			ftype = "privesc-suid"
			cmds  []string
		)
		switch {
		case len(tecs) > 0 && setuid && donoRoot:
			sev = "high"
			det += " — técnica GTFOBins conhecida (dono root)"
			for _, t := range tecs {
				cmds = append(cmds, t.Code)
			}
		case len(tecs) > 0:
			sev = "med"
			det += " — há técnica GTFOBins, mas o bit não é setuid-root: confira o dono antes"
			for _, t := range tecs {
				cmds = append(cmds, t.Code)
			}
		case ehSuidComum(nome):
			sev = "low"
			det += " — SUID comum da distribuição (esperado)"
		default:
			sev = "med"
			ftype = "privesc-suid-custom"
			det += " — SUID fora da lista comum: candidato a análise (custom do CTF)"
		}
		c.add(Achado{FType: ftype, Sev: sev,
			Title:  bit + ": " + nome,
			Detail: det, Cmds: cmds, Fonte: p, Alvo: p})

		if nome == "su" && setuid && donoRoot && ehSuAndroid(p) {
			c.add(Achado{
				FType: "privesc-su-android", Sev: "high",
				Title: "su Android (root sem senha)",
				Detail: "su setuid-root em caminho de system do Android (" + p + "): " +
					"`su 0 <cmd>` ou `su root <cmd>` roda como root SEM senha (eng-build/redroid). " +
					"Precondição: su de eng-build/ro.debuggable=1 e uid no grupo que executa o su. " +
					"Mitigação: ro.adb.secure=1, remover su, build user.",
				Cmds: []string{"su 0 id", "su root id"}, Fonte: p, Alvo: p})
		}
		return nil
	})
}

func ehSuAndroid(p string) bool {
	switch p {
	case "/system/xbin/su", "/system/bin/su", "/sbin/su", "/su/bin/su",
		"/debug_ramdisk/su", "/vendor/bin/su", "/system_ext/bin/su":
		return true
	}
	return filepath.Base(p) == "su" &&
		(strings.HasPrefix(p, "/system/") || strings.HasPrefix(p, "/vendor/") ||
			strings.HasPrefix(p, "/apex/"))
}

func ehSuidComum(nome string) bool {
	comuns := map[string]bool{
		"su": true, "sudo": true, "passwd": true, "chsh": true, "chfn": true,
		"newgrp": true, "gpasswd": true, "mount": true, "umount": true,
		"pkexec": true, "fusermount": true, "fusermount3": true, "ping": true,
		"ping6": true, "dbus-daemon-launch-helper": true, "polkit-agent-helper-1": true,
		"ssh-keysign": true, "chrome-sandbox": true, "vmware-user-suid-wrapper": true,
		"unix_chkpwd": true, "pppd": true, "at": true, "sg": true,
	}
	return comuns[nome]
}

func podeEscrever(p string) bool {
	info, err := os.Stat(p)
	if err != nil {
		return false
	}
	return acesso(info, 0o200, 0o020, 0o002)
}

func legivel(p string) bool {
	info, err := os.Stat(p)
	if err != nil {
		return false
	}
	return acesso(info, 0o400, 0o040, 0o004)
}

func acesso(info os.FileInfo, dono, grupo, outros os.FileMode) bool {
	mode := info.Mode().Perm()
	if os.Getuid() == 0 {
		return true
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return mode&outros != 0
	}
	if int(st.Uid) == os.Getuid() {
		return mode&dono != 0
	}
	if souDoGrupo(int(st.Gid)) {
		return mode&grupo != 0
	}
	return mode&outros != 0
}

func souDoGrupo(gid int) bool {
	if gid == os.Getgid() {
		return true
	}
	gids, err := os.Getgroups()
	if err != nil {
		return false
	}
	for _, g := range gids {
		if g == gid {
			return true
		}
	}
	return false
}
