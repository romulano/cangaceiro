package main

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"io"
	"sort"
	"sync"
)

type fatiaFonte interface {
	ler(off int64, n int) ([]byte, error)
	tamanho() int64
	nome() string
	pedidos() int
}

type fonteMem struct {
	b    []byte
	nm   string
	reqs int
}

func (f *fonteMem) ler(off int64, n int) ([]byte, error) {
	if off < 0 || off > int64(len(f.b)) {
		return nil, fmt.Errorf("offset %d fora do pack (%d bytes)", off, len(f.b))
	}
	fim := off + int64(n)
	if fim > int64(len(f.b)) {
		fim = int64(len(f.b))
	}
	return f.b[off:fim], nil
}
func (f *fonteMem) tamanho() int64 { return int64(len(f.b)) }
func (f *fonteMem) nome() string   { return f.nm }
func (f *fonteMem) pedidos() int   { return f.reqs }

const pedacoRange = 64 << 10

type fonteRange struct {
	c     *cliente
	rel   string
	nm    string
	total int64

	mu     sync.Mutex
	cache  map[int64][]byte
	voo    map[int64]chan struct{}
	ordem  []int64
	maxPed int
	reqs   int
}

func (f *fonteRange) tamanho() int64 { return f.total }
func (f *fonteRange) nome() string   { return f.nm }
func (f *fonteRange) pedidos() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reqs
}

func (f *fonteRange) ler(off int64, n int) ([]byte, error) {
	if off < 0 || off >= f.total {
		return nil, fmt.Errorf("offset %d fora do pack (%d bytes)", off, f.total)
	}
	if off+int64(n) > f.total {
		n = int(f.total - off)
	}
	out := make([]byte, 0, n)
	for lido := 0; lido < n; {
		pos := off + int64(lido)
		ini := (pos / pedacoRange) * pedacoRange
		ped, err := f.pedaco(ini)
		if err != nil {
			return nil, err
		}
		desl := int(pos - ini)
		if desl >= len(ped) {
			break
		}
		copiar := len(ped) - desl
		if copiar > n-lido {
			copiar = n - lido
		}
		out = append(out, ped[desl:desl+copiar]...)
		lido += copiar
	}
	return out, nil
}

func (f *fonteRange) pedaco(ini int64) ([]byte, error) {
	for {
		f.mu.Lock()
		if p, ok := f.cache[ini]; ok {
			f.mu.Unlock()
			return p, nil
		}
		if ch, ok := f.voo[ini]; ok {
			f.mu.Unlock()
			<-ch
			continue
		}
		if f.voo == nil {
			f.voo = map[int64]chan struct{}{}
		}
		ch := make(chan struct{})
		f.voo[ini] = ch
		f.mu.Unlock()

		corpo, err := f.buscar(ini)

		f.mu.Lock()
		delete(f.voo, ini)
		if err == nil {
			f.reqs++
			if f.cache == nil {
				f.cache = map[int64][]byte{}
				f.maxPed = 256
			}
			f.cache[ini] = corpo
			f.ordem = append(f.ordem, ini)
			for len(f.ordem) > f.maxPed {
				delete(f.cache, f.ordem[0])
				f.ordem = f.ordem[1:]
			}
		}
		f.mu.Unlock()
		close(ch)
		if err != nil {
			return nil, err
		}
		return corpo, nil
	}
}

func (f *fonteRange) buscar(ini int64) ([]byte, error) {
	fim := ini + pedacoRange - 1
	if fim >= f.total {
		fim = f.total - 1
	}
	r, err := f.c.getRange(f.rel, ini, fim)
	if err != nil {
		return nil, err
	}
	if r.status != 206 {
		return nil, fmt.Errorf("%s: esperava 206 no Range, veio %d", f.rel, r.status)
	}
	return r.corpo, nil
}

type leitorFatia struct {
	f      fatiaFonte
	abs    int64
	buf    []byte
	pos    int
	inicio int64
}

func novoLeitorFatia(f fatiaFonte, off int64) *leitorFatia {
	return &leitorFatia{f: f, abs: off, inicio: off}
}

func (r *leitorFatia) encher() error {
	if r.pos < len(r.buf) {
		return nil
	}
	r.abs += int64(r.pos)
	r.pos = 0
	b, err := r.f.ler(r.abs, 32<<10)
	if err != nil {
		return err
	}
	if len(b) == 0 {
		return io.EOF
	}
	r.buf = b
	return nil
}

func (r *leitorFatia) ReadByte() (byte, error) {
	if err := r.encher(); err != nil {
		return 0, err
	}
	c := r.buf[r.pos]
	r.pos++
	return c, nil
}

func (r *leitorFatia) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := r.encher(); err != nil {
		return 0, err
	}
	n := copy(p, r.buf[r.pos:])
	r.pos += n
	return n, nil
}

func (r *leitorFatia) posicao() int64 { return r.abs + int64(r.pos) }

type idxV2 struct {
	n       int
	shas    []byte
	crcs    []uint32
	offsets []int64
	packSum string
}

var magicIdx = []byte{0xff, 0x74, 0x4f, 0x63}

func parseIdx(b []byte) (*idxV2, error) {
	if len(b) < 8+256*4+40 {
		return nil, fmt.Errorf("curto demais para um .idx (%d bytes)", len(b))
	}
	if !bytes.HasPrefix(b, magicIdx) {
		return nil, fmt.Errorf("sem o magic \\377tOc — .idx v1 não é suportado")
	}
	if v := binary.BigEndian.Uint32(b[4:8]); v != 2 {
		return nil, fmt.Errorf("versão de .idx não suportada: %d", v)
	}
	fanout := make([]uint32, 256)
	for i := 0; i < 256; i++ {
		fanout[i] = binary.BigEndian.Uint32(b[8+i*4 : 12+i*4])
	}
	for i := 1; i < 256; i++ {
		if fanout[i] < fanout[i-1] {
			return nil, fmt.Errorf("fanout não é monotônico na posição %d", i)
		}
	}
	n := int(fanout[255])
	ix := &idxV2{n: n}
	p := 8 + 256*4
	if p+n*20 > len(b) {
		return nil, fmt.Errorf("tabela de SHA-1 truncada (n=%d)", n)
	}
	ix.shas = b[p : p+n*20]
	p += n * 20
	if p+n*4 > len(b) {
		return nil, fmt.Errorf("tabela de CRC truncada")
	}
	ix.crcs = make([]uint32, n)
	for i := 0; i < n; i++ {
		ix.crcs[i] = binary.BigEndian.Uint32(b[p+i*4 : p+i*4+4])
	}
	p += n * 4
	if p+n*4 > len(b) {
		return nil, fmt.Errorf("tabela de offsets truncada")
	}
	brutos := make([]uint32, n)
	for i := 0; i < n; i++ {
		brutos[i] = binary.BigEndian.Uint32(b[p+i*4 : p+i*4+4])
	}
	p += n * 4
	if len(b) < 40 || p > len(b)-40 {
		return nil, fmt.Errorf("tabela de offsets grandes truncada no .idx")
	}
	grandes := b[p : len(b)-40]
	ix.offsets = make([]int64, n)
	for i := 0; i < n; i++ {
		if brutos[i]&0x8000_0000 == 0 {
			ix.offsets[i] = int64(brutos[i])
			continue
		}
		k := int(brutos[i] & 0x7fff_ffff)
		if (k+1)*8 > len(grandes) {
			return nil, fmt.Errorf("offset grande %d fora da tabela", k)
		}
		ix.offsets[i] = int64(binary.BigEndian.Uint64(grandes[k*8 : k*8+8]))
	}
	ix.packSum = hex.EncodeToString(b[len(b)-40 : len(b)-20])
	return ix, nil
}

func (ix *idxV2) sha(i int) string { return hex.EncodeToString(ix.shas[i*20 : i*20+20]) }

func (ix *idxV2) procurar(sha string) (int, bool) {
	alvo, err := hex.DecodeString(sha)
	if err != nil || len(alvo) != 20 {
		return 0, false
	}
	i := sort.Search(ix.n, func(i int) bool {
		return bytes.Compare(ix.shas[i*20:i*20+20], alvo) >= 0
	})
	if i < ix.n && bytes.Equal(ix.shas[i*20:i*20+20], alvo) {
		return i, true
	}
	return 0, false
}

type packFile struct {
	Nome  string
	idx   *idxV2
	fonte fatiaFonte

	mu       sync.Mutex
	cache    map[int64]objetoPack
	ordem    []int64
	orcamen  int64
	usado    int64
	Externo  func(sha string) (string, []byte, bool)
	CRCFalha int
	CRCOK    int
}

type objetoPack struct {
	tipo  string
	dados []byte
}

func novoPack(nome string, idx *idxV2, fonte fatiaFonte) *packFile {
	return &packFile{Nome: nome, idx: idx, fonte: fonte,
		cache: map[int64]objetoPack{}, orcamen: 64 << 20}
}

func (p *packFile) Objetos() int {
	if p.idx == nil {
		return 0
	}
	return p.idx.n
}

func (p *packFile) Shas() []string {
	if p.idx == nil {
		return nil
	}
	out := make([]string, p.idx.n)
	for i := 0; i < p.idx.n; i++ {
		out[i] = p.idx.sha(i)
	}
	return out
}

func (p *packFile) Tem(sha string) bool {
	if p.idx == nil {
		return false
	}
	_, ok := p.idx.procurar(sha)
	return ok
}

func (p *packFile) Obter(sha string) (string, []byte, error) {
	if p.idx == nil {
		return "", nil, fmt.Errorf("pack %s sem .idx", p.Nome)
	}
	i, ok := p.idx.procurar(sha)
	if !ok {
		return "", nil, fmt.Errorf("%s não está em %s", curto(sha), p.Nome)
	}
	tipo, dados, err := p.resolver(p.idx.offsets[i])
	if err != nil {
		return "", nil, err
	}
	if h := hashObjeto(tipo, dados); h != sha {
		return "", nil, fmt.Errorf("SHA-1 não confere: pedi %s, o conteúdo é %s", curto(sha), curto(h))
	}
	return tipo, dados, nil
}

type cabPack struct {
	tipo    byte
	tam     int64
	dados   int64
	baseOff int64
	baseSha string
}

func (p *packFile) cabecalho(off int64) (cabPack, error) {
	var c cabPack
	r := novoLeitorFatia(p.fonte, off)
	b, err := r.ReadByte()
	if err != nil {
		return c, err
	}
	c.tipo = (b >> 4) & 7
	c.tam = int64(b & 0x0f)
	desl := uint(4)
	for b&0x80 != 0 {
		b, err = r.ReadByte()
		if err != nil {
			return c, err
		}
		c.tam |= int64(b&0x7f) << desl
		desl += 7
	}
	switch c.tipo {
	case 6:
		b, err = r.ReadByte()
		if err != nil {
			return c, err
		}
		v := int64(b & 0x7f)
		for b&0x80 != 0 {
			b, err = r.ReadByte()
			if err != nil {
				return c, err
			}
			v = ((v + 1) << 7) | int64(b&0x7f)
		}
		c.baseOff = off - v
		if c.baseOff < 0 || c.baseOff >= off {
			return c, fmt.Errorf("OFS_DELTA aponta para fora do pack (%d)", c.baseOff)
		}
	case 7:
		sha := make([]byte, 20)
		if _, err := io.ReadFull(r, sha); err != nil {
			return c, err
		}
		c.baseSha = hex.EncodeToString(sha)
	}
	c.dados = r.posicao()
	return c, nil
}

func (p *packFile) inflarEm(inicioObj, off int64, tam int64) ([]byte, uint32, error) {
	r := novoLeitorFatia(p.fonte, off)
	zr, err := zlib.NewReader(r)
	if err != nil {
		return nil, 0, fmt.Errorf("offset %d: não é zlib: %w", off, err)
	}
	defer zr.Close()
	out := make([]byte, 0, tam)
	buf := make([]byte, 32<<10)
	for int64(len(out)) < tam {
		n, err := zr.Read(buf)
		out = append(out, buf[:n]...)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, 0, err
		}
	}
	zr.Read(buf[:1])
	if int64(len(out)) != tam {
		return nil, 0, fmt.Errorf("offset %d: inflou %d, o cabeçalho dizia %d", off, len(out), tam)
	}
	fim := r.posicao()
	bruto, err := p.fonte.ler(inicioObj, int(fim-inicioObj))
	if err != nil {
		return out, 0, nil
	}
	return out, crc32.ChecksumIEEE(bruto), nil
}

func (p *packFile) resolver(off int64) (string, []byte, error) {
	var cadeia []int64
	cur := off
	var tipo string
	var dados []byte

	for {
		if o, ok := p.doCache(cur); ok {
			tipo, dados = o.tipo, o.dados
			break
		}
		c, err := p.cabecalho(cur)
		if err != nil {
			return "", nil, err
		}
		switch c.tipo {
		case 1, 2, 3, 4:
			d, crc, err := p.inflarEm(cur, c.dados, c.tam)
			if err != nil {
				return "", nil, err
			}
			p.conferirCRC(cur, crc)
			tipo = []string{"", "commit", "tree", "blob", "tag"}[c.tipo]
			dados = d
			p.guardar(cur, tipo, dados)
		case 6:
			cadeia = append(cadeia, cur)
			cur = c.baseOff
			if len(cadeia) > 256 {
				return "", nil, fmt.Errorf("cadeia de delta longa demais (>256)")
			}
			continue
		case 7:
			cadeia = append(cadeia, cur)
			if p.idx != nil {
				if i, ok := p.idx.procurar(c.baseSha); ok {
					cur = p.idx.offsets[i]
					if len(cadeia) > 256 {
						return "", nil, fmt.Errorf("cadeia de delta longa demais (>256)")
					}
					continue
				}
			}
			if p.Externo == nil {
				return "", nil, fmt.Errorf("REF_DELTA para base %s fora do pack e sem resolvedor externo", curto(c.baseSha))
			}
			t, d, ok := p.Externo(c.baseSha)
			if !ok {
				return "", nil, fmt.Errorf("REF_DELTA: base %s não foi obtida", curto(c.baseSha))
			}
			tipo, dados = t, d
		default:
			return "", nil, fmt.Errorf("tipo de objeto empacotado desconhecido: %d", c.tipo)
		}
		break
	}

	for i := len(cadeia) - 1; i >= 0; i-- {
		c, err := p.cabecalho(cadeia[i])
		if err != nil {
			return "", nil, err
		}
		delta, crc, err := p.inflarEm(cadeia[i], c.dados, c.tam)
		if err != nil {
			return "", nil, err
		}
		p.conferirCRC(cadeia[i], crc)
		novo, err := aplicarDelta(dados, delta)
		if err != nil {
			return "", nil, fmt.Errorf("offset %d: %w", cadeia[i], err)
		}
		dados = novo
		p.guardar(cadeia[i], tipo, dados)
	}
	return tipo, dados, nil
}

func (p *packFile) conferirCRC(off int64, crc uint32) {
	if p.idx == nil || crc == 0 {
		return
	}
	for i := 0; i < p.idx.n; i++ {
		if p.idx.offsets[i] == off {
			p.mu.Lock()
			if p.idx.crcs[i] == crc {
				p.CRCOK++
			} else {
				p.CRCFalha++
			}
			p.mu.Unlock()
			return
		}
	}
}

func (p *packFile) doCache(off int64) (objetoPack, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	o, ok := p.cache[off]
	return o, ok
}

func (p *packFile) guardar(off int64, tipo string, dados []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.cache[off]; ok {
		return
	}
	p.cache[off] = objetoPack{tipo: tipo, dados: dados}
	p.ordem = append(p.ordem, off)
	p.usado += int64(len(dados))
	for p.usado > p.orcamen && len(p.ordem) > 1 {
		v := p.ordem[0]
		p.ordem = p.ordem[1:]
		if o, ok := p.cache[v]; ok {
			p.usado -= int64(len(o.dados))
			delete(p.cache, v)
		}
	}
}

func aplicarDelta(base, delta []byte) ([]byte, error) {
	i := 0
	tamBase, n, err := varintDelta(delta, i)
	if err != nil {
		return nil, err
	}
	i = n
	if tamBase != len(base) {
		return nil, fmt.Errorf("delta espera base de %d bytes, a base tem %d", tamBase, len(base))
	}
	tamRes, n, err := varintDelta(delta, i)
	if err != nil {
		return nil, err
	}
	i = n
	out := make([]byte, 0, tamRes)
	for i < len(delta) {
		op := delta[i]
		i++
		switch {
		case op&0x80 != 0:
			var off, tam int
			for b := 0; b < 4; b++ {
				if op&(1<<uint(b)) != 0 {
					if i >= len(delta) {
						return nil, fmt.Errorf("delta truncado no offset da cópia")
					}
					off |= int(delta[i]) << uint(8*b)
					i++
				}
			}
			for b := 0; b < 3; b++ {
				if op&(0x10<<uint(b)) != 0 {
					if i >= len(delta) {
						return nil, fmt.Errorf("delta truncado no tamanho da cópia")
					}
					tam |= int(delta[i]) << uint(8*b)
					i++
				}
			}
			if tam == 0 {
				tam = 0x10000
			}
			if off < 0 || tam < 0 || off+tam > len(base) {
				return nil, fmt.Errorf("cópia %d+%d fora da base de %d", off, tam, len(base))
			}
			out = append(out, base[off:off+tam]...)
		case op > 0:
			if i+int(op) > len(delta) {
				return nil, fmt.Errorf("insert de %d bytes além do delta", op)
			}
			out = append(out, delta[i:i+int(op)]...)
			i += int(op)
		default:
			return nil, fmt.Errorf("instrução 0x00 é reservada")
		}
	}
	if len(out) != tamRes {
		return nil, fmt.Errorf("delta produziu %d bytes, declarou %d", len(out), tamRes)
	}
	return out, nil
}

func varintDelta(b []byte, i int) (int, int, error) {
	if i >= len(b) {
		return 0, 0, fmt.Errorf("varint de tamanho truncado")
	}
	c := b[i]
	i++
	v := int(c & 0x7f)
	desl := uint(7)
	for c&0x80 != 0 {
		if i >= len(b) {
			return 0, 0, fmt.Errorf("varint de tamanho truncado")
		}
		c = b[i]
		i++
		v |= int(c&0x7f) << desl
		desl += 7
	}
	return v, i, nil
}
