package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"syscall"
	"time"
)

const (
	flagFIN = 0x01
	flagSYN = 0x02
	flagRST = 0x04
	flagACK = 0x10
)

type resposta struct {
	porta  int
	aberta bool
	ttl    int
	janela int
	ackNum uint32
}

var errSemPermissao = errors.New("socket cru recusado: rode como root ou dê `setcap cap_net_raw+ep` ao binário")

type sonda struct {
	fd        int
	origem    net.IP
	destino   net.IP
	sport     int
	seq       uint32
	pps       int
	respostas chan resposta
}

func novaSonda(destino net.IP, pps int) (*sonda, error) {
	origem, err := ipDeSaida(destino)
	if err != nil {
		return nil, err
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			return nil, errSemPermissao
		}
		return nil, fmt.Errorf("socket cru: %w", err)
	}
	sport := 40000 + rand.Intn(20000)
	return &sonda{
		fd: fd, origem: origem, destino: destino, sport: sport,
		seq: rand.Uint32(), pps: pps, respostas: make(chan resposta, 1024),
	}, nil
}

func (s *sonda) fechar() { syscall.Close(s.fd) }

func ipDeSaida(destino net.IP) (net.IP, error) {
	c, err := net.Dial("udp4", net.JoinHostPort(destino.String(), "9"))
	if err != nil {
		return nil, fmt.Errorf("sem rota até %s: %w", destino, err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).IP.To4(), nil
}

func (s *sonda) enviar(dport int, flags byte, seq, ack uint32) error {
	pkt := montarTCP(s.origem, s.destino, s.sport, dport, flags, seq, ack)
	var sa syscall.SockaddrInet4
	copy(sa.Addr[:], s.destino.To4())
	return syscall.Sendto(s.fd, pkt, 0, &sa)
}

func (s *sonda) varrer(portas []int, parar <-chan struct{}) {
	intervalo := time.Second / time.Duration(s.pps)
	tick := time.NewTicker(intervalo)
	defer tick.Stop()
	for _, p := range portas {
		select {
		case <-parar:
			return
		case <-tick.C:
		}
		_ = s.enviar(p, flagSYN, s.seq, 0)
	}
}

func (s *sonda) ouvir(sondadas map[int]bool, parar <-chan struct{}) {
	tv := syscall.NsecToTimeval(int64(200 * time.Millisecond))
	_ = syscall.SetsockoptTimeval(s.fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	buf := make([]byte, 65535)
	vistas := map[int]bool{}
	defer close(s.respostas)
	for {
		select {
		case <-parar:
			return
		default:
		}
		n, _, err := syscall.Recvfrom(s.fd, buf, 0)
		if err != nil || n <= 0 {
			continue
		}
		r, ok := lerResposta(buf[:n], s.destino, s.sport, s.seq+1)
		if !ok || !sondadas[r.porta] {
			continue
		}
		if r.aberta {
			_ = s.enviar(r.porta, flagRST, s.seq+1, 0)
		}
		if vistas[r.porta] {
			continue
		}
		vistas[r.porta] = true
		s.respostas <- r
	}
}

func lerResposta(b []byte, destino net.IP, sport int, ackEsperado uint32) (resposta, bool) {
	if len(b) < 20 || b[0]>>4 != 4 || b[9] != syscall.IPPROTO_TCP {
		return resposta{}, false
	}
	ihl := int(b[0]&0x0f) * 4
	if len(b) < ihl+20 || !net.IP(b[12:16]).Equal(destino.To4()) {
		return resposta{}, false
	}
	tcp := b[ihl:]
	if int(binary.BigEndian.Uint16(tcp[2:4])) != sport {
		return resposta{}, false
	}
	flags := tcp[13]
	r := resposta{
		porta:  int(binary.BigEndian.Uint16(tcp[0:2])),
		ttl:    int(b[8]),
		janela: int(binary.BigEndian.Uint16(tcp[14:16])),
		ackNum: binary.BigEndian.Uint32(tcp[8:12]),
	}
	switch {
	case flags&flagSYN != 0 && flags&flagACK != 0 && r.ackNum == ackEsperado:
		r.aberta = true
		return r, true
	case flags&flagRST != 0 && (flags&flagACK == 0 || r.ackNum == ackEsperado):
		return r, true
	}
	return resposta{}, false
}

func montarTCP(src, dst net.IP, sport, dport int, flags byte, seq, ack uint32) []byte {
	opcoes := []byte{}
	if flags&flagSYN != 0 {
		opcoes = []byte{2, 4, 0x05, 0xb4}
	}
	h := make([]byte, 20+len(opcoes))
	binary.BigEndian.PutUint16(h[0:2], uint16(sport))
	binary.BigEndian.PutUint16(h[2:4], uint16(dport))
	binary.BigEndian.PutUint32(h[4:8], seq)
	binary.BigEndian.PutUint32(h[8:12], ack)
	h[12] = byte(len(h)/4) << 4
	h[13] = flags
	binary.BigEndian.PutUint16(h[14:16], 64240)
	copy(h[20:], opcoes)
	binary.BigEndian.PutUint16(h[16:18], checksumTCP(src, dst, h))
	return h
}

func checksumTCP(src, dst net.IP, seg []byte) uint16 {
	pseudo := make([]byte, 12, 12+len(seg)+1)
	copy(pseudo[0:4], src.To4())
	copy(pseudo[4:8], dst.To4())
	pseudo[9] = syscall.IPPROTO_TCP
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(seg)))
	dados := append(pseudo, seg...)
	if len(dados)%2 == 1 {
		dados = append(dados, 0)
	}
	var soma uint32
	for i := 0; i < len(dados); i += 2 {
		soma += uint32(binary.BigEndian.Uint16(dados[i : i+2]))
	}
	for soma>>16 != 0 {
		soma = soma&0xffff + soma>>16
	}
	return ^uint16(soma)
}
