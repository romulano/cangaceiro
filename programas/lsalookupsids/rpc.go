package main

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	defaultFrag = 4280
	maxResponse = 16 << 20

	ptRequest  = 0
	ptResponse = 2
	ptFault    = 3
	ptBind     = 11
	ptBindAck  = 12
	ptBindNak  = 13

	opClose       = 0
	opQueryInfo   = 7
	opLookupSids  = 15
	opOpenPolicy2 = 44
)

var (
	// 12345778-1234-abcd-ef00-0123456789ab
	uuidLSARPC = []byte{0x78, 0x57, 0x34, 0x12, 0x34, 0x12, 0xcd, 0xab, 0xef, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab}
	// 8a885d04-1ceb-11c9-9fe8-08002b104860
	uuidNDR = []byte{0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60}
)

// ---- SID ----

type sid struct {
	rev  uint8
	auth uint64 // 48 bits
	sub  []uint32
}

func parseSID(s string) (sid, error) {
	p := strings.Split(strings.TrimSpace(s), "-")
	if len(p) < 4 || !strings.EqualFold(p[0], "S") || p[1] != "1" {
		return sid{}, errors.New("formato esperado S-1-<autoridade>-<subautoridade>...")
	}
	if len(p)-3 > 15 {
		return sid{}, errors.New("mais de 15 subautoridades")
	}
	auth, err := strconv.ParseUint(p[2], 0, 48)
	if err != nil {
		return sid{}, fmt.Errorf("autoridade inválida %q", p[2])
	}
	out := sid{rev: 1, auth: auth}
	for _, x := range p[3:] {
		v, err := strconv.ParseUint(x, 10, 32)
		if err != nil {
			return sid{}, fmt.Errorf("subautoridade inválida %q", x)
		}
		out.sub = append(out.sub, uint32(v))
	}
	return out, nil
}

func (s sid) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "S-%d-%d", s.rev, s.auth)
	for _, v := range s.sub {
		fmt.Fprintf(&b, "-%d", v)
	}
	return b.String()
}

func (s sid) child(rid uint32) sid {
	sub := make([]uint32, 0, len(s.sub)+1)
	sub = append(sub, s.sub...)
	return sid{rev: s.rev, auth: s.auth, sub: append(sub, rid)}
}

// ndr grava o SID como RPC_SID, precedido pelo tamanho do array conformante.
func (s sid) ndr(w *writer) {
	w.u32(uint32(len(s.sub)))
	w.u8(s.rev)
	w.u8(uint8(len(s.sub)))
	for shift := 40; shift >= 0; shift -= 8 {
		w.u8(uint8(s.auth >> uint(shift)))
	}
	for _, v := range s.sub {
		w.u32(v)
	}
}

func sidTypeName(t uint16) string {
	names := []string{"", "SidTypeUser", "SidTypeGroup", "SidTypeDomain", "SidTypeAlias", "SidTypeWellKnownGroup",
		"SidTypeDeletedAccount", "SidTypeInvalid", "SidTypeUnknown", "SidTypeComputer", "SidTypeLabel"}
	if t >= 1 && int(t) < len(names) {
		return names[t]
	}
	return fmt.Sprintf("SidType(%d)", t)
}

// ---- leitura NDR ----

// ndrReader guarda o primeiro erro; leituras seguintes devolvem zero.
type ndrReader struct {
	b   []byte
	off int
	err error
}

func (r *ndrReader) take(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || n > len(r.b)-r.off {
		r.err = errors.New("resposta NDR truncada ou malformada")
		return nil
	}
	p := r.b[r.off : r.off+n]
	r.off += n
	return p
}

func (r *ndrReader) align(n int) {
	if rem := r.off % n; rem != 0 {
		r.take(n - rem)
	}
}

func (r *ndrReader) u16() uint16 {
	r.align(2)
	if p := r.take(2); p != nil {
		return le.Uint16(p)
	}
	return 0
}

func (r *ndrReader) u32() uint32 {
	r.align(4)
	if p := r.take(4); p != nil {
		return le.Uint32(p)
	}
	return 0
}

// unicodeHeader lê a parte fixa de RPC_UNICODE_STRING.
func (r *ndrReader) unicodeHeader() (length uint16, ptr uint32) {
	r.align(4)
	length = r.u16()
	r.u16()
	return length, r.u32()
}

// unicodeData lê o buffer apontado (array conformante e variante de WCHAR).
func (r *ndrReader) unicodeData(length uint16) string {
	r.u32()
	r.u32()
	actual := r.u32()
	if r.err == nil && uint64(actual)*2 > uint64(len(r.b)-r.off) {
		r.err = errors.New("string NDR maior que a resposta")
	}
	if r.err != nil {
		return ""
	}
	p := r.take(int(actual) * 2)
	if len(p) > int(length) {
		p = p[:length]
	}
	u := make([]uint16, 0, len(p)/2)
	for i := 0; i+1 < len(p); i += 2 {
		u = append(u, le.Uint16(p[i:]))
	}
	return string(utf16.Decode(u))
}

func (r *ndrReader) sid() sid {
	maxCount := r.u32()
	h := r.take(8)
	if h == nil {
		return sid{}
	}
	if uint32(h[1]) != maxCount || h[1] > 15 {
		r.err = errors.New("SID malformado na resposta")
		return sid{}
	}
	s := sid{rev: h[0]}
	for _, b := range h[2:8] {
		s.auth = s.auth<<8 | uint64(b)
	}
	for i := 0; i < int(h[1]); i++ {
		s.sub = append(s.sub, r.u32())
	}
	return s
}

// ---- DCE/RPC ----

type rpcClient struct {
	pipe    *smbClient
	callID  uint32
	maxFrag int
	rbuf    []byte
}

func rpcPDU(ptype, flags uint8, callID uint32, body []byte) []byte {
	var w writer
	w.raw([]byte{5, 0, ptype, flags, 0x10, 0, 0, 0})
	w.u16(uint16(16 + len(body)))
	w.u16(0) // sem autenticação no nível RPC
	w.u32(callID)
	w.raw(body)
	return w.b
}

// recvPDU lê exatamente um fragmento, juntando leituras parciais do pipe.
func (r *rpcClient) recvPDU() ([]byte, error) {
	need := 16
	for {
		if len(r.rbuf) >= 16 {
			if r.rbuf[0] != 5 || r.rbuf[4]&0xF0 != 0x10 {
				return nil, errors.New("cabeçalho DCE/RPC inválido")
			}
			need = int(le.Uint16(r.rbuf[8:]))
			if need < 16 {
				return nil, errors.New("tamanho de fragmento DCE/RPC inválido")
			}
		}
		if len(r.rbuf) >= need {
			p := r.rbuf[:need:need]
			r.rbuf = r.rbuf[need:]
			if le.Uint32(p[12:]) != r.callID {
				return nil, errors.New("call_id inesperado na resposta DCE/RPC")
			}
			return p, nil
		}
		data, err := r.pipe.readPipe()
		if err != nil {
			return nil, err
		}
		r.rbuf = append(r.rbuf, data...)
	}
}

func (r *rpcClient) bind() error {
	r.callID++
	var w writer
	w.u16(defaultFrag)
	w.u16(defaultFrag)
	w.u32(0)
	w.raw([]byte{1, 0, 0, 0}) // um contexto
	w.u16(0)
	w.raw([]byte{1, 0}) // uma sintaxe de transferência
	w.raw(uuidLSARPC)
	w.u32(0) // versão 0.0
	w.raw(uuidNDR)
	w.u32(2)
	if err := r.pipe.writePipe(rpcPDU(ptBind, 3, r.callID, w.b)); err != nil {
		return err
	}
	p, err := r.recvPDU()
	if err != nil {
		return err
	}
	switch p[2] {
	case ptBindAck:
	case ptBindNak:
		if len(p) >= 18 {
			return fmt.Errorf("bind_nak, motivo %d", le.Uint16(p[16:]))
		}
		return errors.New("bind_nak")
	default:
		return fmt.Errorf("PDU inesperado no bind: tipo %d", p[2])
	}
	rd := &ndrReader{b: p, off: 16}
	rd.u16()
	serverRecv := int(rd.u16())
	rd.u32()
	rd.take(int(rd.u16())) // endereço secundário
	rd.align(4)
	count := rd.take(4)
	result, reason := rd.u16(), rd.u16()
	if rd.err != nil {
		return rd.err
	}
	if count[0] < 1 || result != 0 {
		return fmt.Errorf("contexto LSARPC rejeitado (resultado %d, motivo %d)", result, reason)
	}
	if serverRecv >= 1024 && serverRecv < r.maxFrag {
		r.maxFrag = serverRecv
	}
	return nil
}

// call envia uma requisição, fragmentando se preciso, e devolve o stub completo da resposta.
func (r *rpcClient) call(opnum uint16, stub []byte) ([]byte, error) {
	r.callID++
	chunk := (r.maxFrag - 24) &^ 7
	for off := 0; ; {
		end := min(off+chunk, len(stub))
		var flags uint8
		if off == 0 {
			flags |= 1
		}
		if end == len(stub) {
			flags |= 2
		}
		var w writer
		w.u32(uint32(len(stub) - off))
		w.u16(0)
		w.u16(opnum)
		w.raw(stub[off:end])
		if err := r.pipe.writePipe(rpcPDU(ptRequest, flags, r.callID, w.b)); err != nil {
			return nil, err
		}
		off = end
		if off == len(stub) {
			break
		}
	}

	var out []byte
	for {
		p, err := r.recvPDU()
		if err != nil {
			return nil, err
		}
		if p[2] == ptFault {
			if len(p) < 28 {
				return nil, errors.New("RPC fault")
			}
			code := le.Uint32(p[24:])
			if code == 5 {
				return nil, errors.New("RPC fault 0x00000005 (acesso negado)")
			}
			return nil, fmt.Errorf("RPC fault 0x%08X", code)
		}
		if p[2] != ptResponse || len(p) < 24 {
			return nil, fmt.Errorf("PDU inesperado na resposta: tipo %d", p[2])
		}
		out = append(out, p[24:]...)
		if len(out) > maxResponse {
			return nil, errors.New("resposta RPC grande demais")
		}
		if p[3]&2 != 0 {
			return out, nil
		}
	}
}

// ---- LSARPC ----

// openPolicy tenta máscaras de acesso alternativas quando o servidor nega a primeira.
func (r *rpcClient) openPolicy() (handle []byte, access uint32, err error) {
	// MAXIMUM_ALLOWED; VIEW_LOCAL_INFORMATION|LOOKUP_NAMES; LOOKUP_NAMES
	for _, access = range []uint32{0x02000000, 0x00000801, 0x00000800} {
		var w writer
		w.u32(0)  // SystemName nulo
		w.u32(24) // LSAPR_OBJECT_ATTRIBUTES.Length
		w.zero(20)
		w.u32(access)
		var resp []byte
		if resp, err = r.call(opOpenPolicy2, w.b); err != nil {
			return nil, access, err
		}
		rd := &ndrReader{b: resp}
		h := rd.take(20)
		st := ntStatus(rd.u32())
		if rd.err != nil {
			return nil, access, rd.err
		}
		if st == stSuccess {
			return h, access, nil
		}
		err = st
		if st != stAccessDenied {
			break
		}
	}
	return nil, access, err
}

func (r *rpcClient) closeHandle(handle []byte) {
	_, _ = r.call(opClose, handle)
}

// accountDomain consulta PolicyAccountDomainInformation (nível 5).
func (r *rpcClient) accountDomain(handle []byte) (string, sid, error) {
	var w writer
	w.raw(handle)
	w.u16(5)
	resp, err := r.call(opQueryInfo, w.b)
	if err != nil {
		return "", sid{}, err
	}
	if len(resp) < 4 {
		return "", sid{}, errors.New("resposta LSA truncada")
	}
	if st := ntStatus(le.Uint32(resp[len(resp)-4:])); st != stSuccess {
		return "", sid{}, st
	}
	rd := &ndrReader{b: resp}
	if rd.u32() == 0 {
		return "", sid{}, errors.New("servidor não devolveu informação de domínio")
	}
	if level := rd.u16(); level != 5 {
		return "", sid{}, fmt.Errorf("nível de informação inesperado: %d", level)
	}
	length, namePtr := rd.unicodeHeader()
	sidPtr := rd.u32()
	name := ""
	if namePtr != 0 {
		name = rd.unicodeData(length)
	}
	if rd.err == nil && sidPtr == 0 {
		return name, sid{}, errors.New("servidor não devolveu o SID; informe -domain-sid")
	}
	s := rd.sid()
	return name, s, rd.err
}

type translatedName struct {
	use    uint16
	name   string
	domain string
}

func (n translatedName) mapped() bool {
	return n.use != 0 && n.use != 7 && n.use != 8
}

// lookupSids devolve um item por SID, na mesma ordem do pedido.
func (r *rpcClient) lookupSids(handle []byte, sids []sid) ([]translatedName, error) {
	var w writer
	w.raw(handle)
	w.u32(uint32(len(sids)))
	w.u32(0x00020000) // ponteiro para o array
	w.u32(uint32(len(sids)))
	for i := range sids {
		w.u32(0x00020004 + uint32(i)*4)
	}
	for _, s := range sids {
		s.ndr(&w)
	}
	w.u32(0) // TranslatedNames.Entries
	w.u32(0) // TranslatedNames.Names
	w.u16(1) // LsapLookupWksta
	w.u16(0)
	w.u32(0) // MappedCount

	resp, err := r.call(opLookupSids, w.b)
	if err != nil {
		return nil, err
	}
	if len(resp) < 4 {
		return nil, errors.New("resposta LSA truncada")
	}
	switch st := ntStatus(le.Uint32(resp[len(resp)-4:])); st {
	case stSuccess, stSomeNotMapped:
	case stNoneMapped:
		out := make([]translatedName, len(sids))
		for i := range out {
			out[i].use = 8
		}
		return out, nil
	default:
		return nil, st
	}

	rd := &ndrReader{b: resp}
	domains := rd.referencedDomains()
	entries := rd.u32()
	namesPtr := rd.u32()
	if rd.err != nil {
		return nil, rd.err
	}
	if int64(entries) != int64(len(sids)) || namesPtr == 0 {
		return nil, fmt.Errorf("servidor devolveu %d nomes para %d SIDs", entries, len(sids))
	}
	if rd.u32() != entries && rd.err == nil {
		return nil, errors.New("contagem inconsistente em TranslatedNames")
	}

	type fixed struct {
		length uint16
		ptr    uint32
	}
	out := make([]translatedName, len(sids))
	heads := make([]fixed, len(sids))
	for i := range out {
		rd.align(4)
		out[i].use = rd.u16()
		heads[i].length, heads[i].ptr = rd.unicodeHeader()
		idx := int32(rd.u32())
		if idx >= 0 && int(idx) < len(domains) {
			out[i].domain = domains[idx]
		}
	}
	for i, h := range heads {
		if h.ptr != 0 {
			out[i].name = rd.unicodeData(h.length)
		}
	}
	return out, rd.err
}

func (r *ndrReader) referencedDomains() []string {
	if r.u32() == 0 {
		return nil
	}
	entries := r.u32()
	ptr := r.u32()
	r.u32() // MaxEntries
	if ptr == 0 || r.err != nil {
		return nil
	}
	if r.u32() != entries && r.err == nil {
		r.err = errors.New("contagem inconsistente em ReferencedDomains")
	}
	type fixed struct {
		length       uint16
		name, sidPtr uint32
	}
	var heads []fixed
	for i := uint32(0); i < entries && r.err == nil; i++ {
		var f fixed
		f.length, f.name = r.unicodeHeader()
		f.sidPtr = r.u32()
		heads = append(heads, f)
	}
	names := make([]string, 0, len(heads))
	for _, f := range heads {
		name := ""
		if f.name != 0 {
			name = r.unicodeData(f.length)
		}
		if f.sidPtr != 0 {
			r.sid()
		}
		names = append(names, name)
	}
	return names
}
