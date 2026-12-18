package main

import (
	"bytes"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
)

type entradaIndex struct {
	Caminho string
	Hash    string
	Modo    uint32
	Tam     uint32
	Estagio int
}

type indexGit struct {
	Versao      uint32
	Entradas    []entradaIndex
	ArvoresTREE []string
	Extensoes   []string
	TrailerOK   bool
}

func parseIndex(b []byte) (*indexGit, error) {
	if len(b) < 12+20 {
		return nil, fmt.Errorf("curto demais para um índice (%d bytes)", len(b))
	}
	if !bytes.HasPrefix(b, []byte("DIRC")) {
		return nil, fmt.Errorf("assinatura %q não é DIRC", primeirosBytes(b, 4))
	}
	ix := &indexGit{Versao: binary.BigEndian.Uint32(b[4:8])}
	if ix.Versao < 2 || ix.Versao > 4 {
		return nil, fmt.Errorf("versão de índice não suportada: %d", ix.Versao)
	}
	n := int(binary.BigEndian.Uint32(b[8:12]))
	if n < 0 || n > 5_000_000 {
		return nil, fmt.Errorf("contagem de entradas absurda: %d", n)
	}

	corpo, trailer := b[:len(b)-20], b[len(b)-20:]
	soma := sha1.Sum(corpo)
	ix.TrailerOK = bytes.Equal(soma[:], trailer)

	off := 12
	anterior := ""
	for i := 0; i < n; i++ {
		e, novoOff, nome, err := parseEntradaIndex(b, off, ix.Versao, anterior)
		if err != nil {
			return nil, fmt.Errorf("entrada %d: %w", i, err)
		}
		anterior = nome
		ix.Entradas = append(ix.Entradas, e)
		off = novoOff
	}

	for off+8 <= len(b)-20 {
		sig := string(b[off : off+4])
		tam := int(binary.BigEndian.Uint32(b[off+4 : off+8]))
		if tam < 0 || off+8+tam > len(b)-20 {
			break
		}
		dados := b[off+8 : off+8+tam]
		ix.Extensoes = append(ix.Extensoes, sig)
		if sig == "TREE" {
			ix.ArvoresTREE = append(ix.ArvoresTREE, parseExtTREE(dados)...)
		}
		off += 8 + tam
	}
	return ix, nil
}

func parseEntradaIndex(b []byte, off int, versao uint32, anterior string) (entradaIndex, int, string, error) {
	var e entradaIndex
	const fixo = 62
	if off+fixo > len(b) {
		return e, 0, "", fmt.Errorf("truncada")
	}
	e.Modo = binary.BigEndian.Uint32(b[off+24 : off+28])
	e.Tam = binary.BigEndian.Uint32(b[off+36 : off+40])
	e.Hash = hex.EncodeToString(b[off+40 : off+60])
	flags := binary.BigEndian.Uint16(b[off+60 : off+62])
	estendida := flags&0x4000 != 0
	e.Estagio = int((flags >> 12) & 0x3)
	tamNome := int(flags & 0x0FFF)
	p := off + fixo
	if estendida && versao >= 3 {
		if p+2 > len(b) {
			return e, 0, "", fmt.Errorf("flags estendidas truncadas")
		}
		p += 2
	}

	var nome string
	if versao < 4 {
		nul := bytes.IndexByte(b[p:], 0)
		if nul < 0 {
			return e, 0, "", fmt.Errorf("nome sem NUL")
		}
		nome = string(b[p : p+nul])
		if tamNome < 0x0FFF && tamNome != len(nome) {
			return e, 0, "", fmt.Errorf("tamanho do nome (%d) ≠ nome lido (%d)", tamNome, len(nome))
		}
		inicioNome := fixo
		if estendida && versao >= 3 {
			inicioNome = 64
		}
		total := (inicioNome + len(nome) + 8) & ^7
		off += total
	} else {
		remove, np, err := varintIndex(b, p)
		if err != nil {
			return e, 0, "", err
		}
		if remove > len(anterior) {
			return e, 0, "", fmt.Errorf("v4: pediu remover %d de um caminho de %d", remove, len(anterior))
		}
		nul := bytes.IndexByte(b[np:], 0)
		if nul < 0 {
			return e, 0, "", fmt.Errorf("v4: sufixo sem NUL")
		}
		nome = anterior[:len(anterior)-remove] + string(b[np:np+nul])
		off = np + nul + 1
	}
	e.Caminho = nome
	return e, off, nome, nil
}

func varintIndex(b []byte, off int) (int, int, error) {
	if off >= len(b) {
		return 0, 0, fmt.Errorf("varint truncado")
	}
	c := b[off]
	off++
	v := int(c & 0x7f)
	for c&0x80 != 0 {
		if off >= len(b) {
			return 0, 0, fmt.Errorf("varint truncado")
		}
		c = b[off]
		off++
		v = ((v + 1) << 7) | int(c&0x7f)
	}
	return v, off, nil
}

func parseExtTREE(d []byte) []string {
	var out []string
	for i := 0; i < len(d); {
		nul := bytes.IndexByte(d[i:], 0)
		if nul < 0 {
			break
		}
		i += nul + 1
		nl := bytes.IndexByte(d[i:], '\n')
		if nl < 0 {
			break
		}
		linha := string(d[i : i+nl])
		i += nl + 1
		esp := bytes.IndexByte([]byte(linha), ' ')
		if esp < 0 {
			break
		}
		n, err := strconv.Atoi(linha[:esp])
		if err != nil {
			break
		}
		if n < 0 {
			continue
		}
		if i+20 > len(d) {
			break
		}
		out = append(out, hex.EncodeToString(d[i:i+20]))
		i += 20
	}
	return out
}

func primeirosBytes(b []byte, n int) string {
	if len(b) < n {
		n = len(b)
	}
	return string(b[:n])
}
