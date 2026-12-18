package main

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
	"unicode/utf16"
)

type registroDS struct {
	Nome string
	ID   string
}

func parseDSStore(b []byte) ([]registroDS, error) {
	if len(b) < 36 || string(b[4:8]) != "Bud1" {
		return nil, fmt.Errorf("sem o magic Bud1")
	}
	offRoot := int(binary.BigEndian.Uint32(b[8:12]))
	tamRoot := int(binary.BigEndian.Uint32(b[12:16]))
	if offRoot+4+tamRoot > len(b) || tamRoot < 8 {
		return nil, fmt.Errorf("bloco raiz fora do arquivo (off=%d tam=%d)", offRoot, tamRoot)
	}
	root := b[offRoot+4 : offRoot+4+tamRoot]

	nBlocos := int(binary.BigEndian.Uint32(root[0:4]))
	if nBlocos < 0 || 8+nBlocos*4 > len(root) {
		return nil, fmt.Errorf("tabela de blocos inconsistente (%d)", nBlocos)
	}
	enderecos := make([]uint32, nBlocos)
	for i := 0; i < nBlocos; i++ {
		enderecos[i] = binary.BigEndian.Uint32(root[8+i*4 : 12+i*4])
	}
	arred := ((nBlocos + 255) / 256) * 256
	p := 8 + arred*4
	if p+4 > len(root) {
		return nil, fmt.Errorf("diretório do allocator truncado")
	}
	nDirs := int(binary.BigEndian.Uint32(root[p : p+4]))
	p += 4
	raizDSDB := -1
	for i := 0; i < nDirs && p < len(root); i++ {
		n := int(root[p])
		p++
		if p+n+4 > len(root) {
			break
		}
		nome := string(root[p : p+n])
		p += n
		bloco := int(binary.BigEndian.Uint32(root[p : p+4]))
		p += 4
		if nome == "DSDB" {
			raizDSDB = bloco
		}
	}
	if raizDSDB < 0 || raizDSDB >= len(enderecos) {
		return nil, fmt.Errorf("entrada DSDB ausente")
	}
	cab, err := blocoDS(b, enderecos[raizDSDB])
	if err != nil || len(cab) < 20 {
		return nil, fmt.Errorf("cabeçalho da árvore ilegível")
	}
	noRaiz := int(binary.BigEndian.Uint32(cab[0:4]))

	var out []registroDS
	visto := map[int]bool{}
	var andar func(n int) error
	andar = func(n int) error {
		if n < 0 || n >= len(enderecos) || visto[n] {
			return nil
		}
		visto[n] = true
		blk, err := blocoDS(b, enderecos[n])
		if err != nil || len(blk) < 8 {
			return err
		}
		modo := int(binary.BigEndian.Uint32(blk[0:4]))
		cont := int(binary.BigEndian.Uint32(blk[4:8]))
		q := 8
		for i := 0; i < cont; i++ {
			if modo != 0 {
				if q+4 > len(blk) {
					return nil
				}
				filho := int(binary.BigEndian.Uint32(blk[q : q+4]))
				q += 4
				andar(filho)
			}
			r, np, err := lerRegistroDS(blk, q)
			if err != nil {
				return nil
			}
			q = np
			out = append(out, r)
		}
		if modo != 0 {
			andar(modo)
		}
		return nil
	}
	if err := andar(noRaiz); err != nil {
		return out, err
	}
	return out, nil
}

func blocoDS(b []byte, addr uint32) ([]byte, error) {
	off := int(addr&^0x1f) + 4
	tam := 1 << (addr & 0x1f)
	if off < 0 || off+tam > len(b) {
		return nil, fmt.Errorf("bloco %x fora do arquivo", addr)
	}
	return b[off : off+tam], nil
}

func lerRegistroDS(blk []byte, q int) (registroDS, int, error) {
	var r registroDS
	if q+4 > len(blk) {
		return r, q, fmt.Errorf("registro truncado")
	}
	n := int(binary.BigEndian.Uint32(blk[q : q+4]))
	q += 4
	if n < 0 || q+2*n+8 > len(blk) {
		return r, q, fmt.Errorf("nome truncado")
	}
	u := make([]uint16, n)
	for i := 0; i < n; i++ {
		u[i] = binary.BigEndian.Uint16(blk[q+2*i : q+2*i+2])
	}
	r.Nome = string(utf16.Decode(u))
	q += 2 * n
	r.ID = string(blk[q : q+4])
	tipo := string(blk[q+4 : q+8])
	q += 8
	switch tipo {
	case "bool":
		q++
	case "long", "shor", "type":
		q += 4
	case "comp", "dutc":
		q += 8
	case "blob", "ustr":
		if q+4 > len(blk) {
			return r, q, fmt.Errorf("blob truncado")
		}
		l := int(binary.BigEndian.Uint32(blk[q : q+4]))
		q += 4
		if tipo == "ustr" {
			l *= 2
		}
		if l < 0 || q+l > len(blk) {
			return r, q, fmt.Errorf("blob truncado")
		}
		q += l
	default:
		return r, q, fmt.Errorf("tipo de registro desconhecido: %q", tipo)
	}
	return r, q, nil
}

func nomesDS(rs []registroDS) []string {
	set := map[string]bool{}
	for _, r := range rs {
		n := strings.TrimSpace(r.Nome)
		if n != "" && !strings.ContainsAny(n, "\x00\n\r") {
			set[n] = true
		}
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func (d *dump) varrerDSStore() {
	u := d.c.raiz() + ".DS_Store"
	r, err := d.c.get(u)
	if err != nil {
		return
	}
	emitHTTP(r)
	if !r.ok() || len(r.corpo) < 36 {
		d.naoTestado(".DS_Store: " + fmt.Sprint(r.status) + " — nomes fora de wordlist não foram colhidos")
		return
	}
	regs, err := parseDSStore(r.corpo)
	if err != nil && len(regs) == 0 {
		d.naoTestado(".DS_Store: presente e ilegível (" + err.Error() + ")")
		return
	}
	nomes := nomesDS(regs)
	if len(nomes) == 0 {
		return
	}
	saida("\n.DS_Store: %d nomes decodificados em %s\n", len(nomes), u)
	for _, n := range nomes {
		saida("  %s\n", n)
	}
	emit("finding", evt{"ftype": "dsstore-exposto", "sev": "med",
		"title":  ".DS_Store exposto: " + fmt.Sprint(len(nomes)) + " nomes do diretório",
		"detail": "nomes decodificados do allocator Buddy (não vêm de wordlist nenhuma): " + strings.Join(nomes, ", "),
		"url":    u, "alvo": u,
		"cmds": []string{"dirfuzz -u " + d.c.raiz() + "FUZZ -w <lista com os nomes acima>"}})
}
