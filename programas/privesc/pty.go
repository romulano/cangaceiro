package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"
	"unsafe"
)

const (
	tiocSPTLCK = 0x40045431
	tiocGPTN   = 0x80045430
)

func abrirPTY() (mestre *os.File, escravo string, err error) {
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		return nil, "", err
	}
	var destrava int32
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, m.Fd(), tiocSPTLCK,
		uintptr(unsafe.Pointer(&destrava))); e != 0 {
		m.Close()
		return nil, "", fmt.Errorf("destravando pty: %v", e)
	}
	var n int32
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, m.Fd(), tiocGPTN,
		uintptr(unsafe.Pointer(&n))); e != 0 {
		m.Close()
		return nil, "", fmt.Errorf("numerando pty: %v", e)
	}
	return m, "/dev/pts/" + strconv.Itoa(int(n)), nil
}

func suComSenha(usuario, senha, script string, espera time.Duration) error {
	m, escravo, err := abrirPTY()
	if err != nil {
		return err
	}
	defer m.Close()

	s, err := os.OpenFile(escravo, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return err
	}
	defer s.Close()

	cmd := exec.Command("su", usuario, "-c", script)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = s, s, s
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		return err
	}

	go func() {
		time.Sleep(400 * time.Millisecond)
		m.Write([]byte(senha + "\n"))
	}()
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, err := m.Read(buf); err != nil {
				return
			}
		}
	}()

	pronto := make(chan error, 1)
	go func() { pronto <- cmd.Wait() }()
	select {
	case <-pronto:
		return nil
	case <-time.After(espera):
		if cmd.Process != nil {
			cmd.Process.Kill()
		}
		return errors.New("su não retornou no tempo previsto")
	}
}
