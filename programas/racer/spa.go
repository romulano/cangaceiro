package main

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

type stream struct {
	idx    int
	status int
	hdrs   http.Header
	corpo  []byte
	tam    int
	fim    time.Time
	erro   string
	pronto bool
}

type controleFluxo struct {
	mu      sync.Mutex
	cond    *sync.Cond
	conn    int64
	stream  map[uint32]int64
	inicial int64
	erro    error
}

func novoFluxo() *controleFluxo {
	f := &controleFluxo{conn: 65535, stream: map[uint32]int64{}, inicial: 65535}
	f.cond = sync.NewCond(&f.mu)
	return f
}

func (f *controleFluxo) novoStream(id uint32) {
	f.mu.Lock()
	f.stream[id] = f.inicial
	f.mu.Unlock()
}

func (f *controleFluxo) creditar(id uint32, n int64) {
	f.mu.Lock()
	if id == 0 {
		f.conn += n
	} else {
		f.stream[id] += n
	}
	f.cond.Broadcast()
	f.mu.Unlock()
}

func (f *controleFluxo) ajustarInicial(v int64) {
	f.mu.Lock()
	d := v - f.inicial
	f.inicial = v
	for id := range f.stream {
		f.stream[id] += d
	}
	f.cond.Broadcast()
	f.mu.Unlock()
}

func (f *controleFluxo) falhar(err error) {
	f.mu.Lock()
	f.erro = err
	f.cond.Broadcast()
	f.mu.Unlock()
}

func (f *controleFluxo) pegar(id uint32, n int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for f.erro == nil && (f.conn < n || f.stream[id] < n) {
		f.cond.Wait()
	}
	if f.erro != nil {
		return f.erro
	}
	f.conn -= n
	f.stream[id] -= n
	return nil
}

func rodarSPA(reqs []*Req, o *opcoes) []resultado {
	res := make([]resultado, o.n)
	for ini := 0; ini < o.n; ini += o.c {
		fim := min(ini+o.c, o.n)
		if err := rodarLoteSPA(reqs, o, ini, fim, res); err != nil {
			for i := ini; i < fim; i++ {
				if res[i].N == 0 {
					res[i] = resultado{N: i + 1, Fonte: i % len(reqs), Erro: err.Error()}
				}
			}
		}
	}
	return res
}

func rodarLoteSPA(reqs []*Req, o *opcoes, ini, fim int, res []resultado) error {
	base := reqs[0]
	c, err := conectar(base, o, []string{"h2"})
	if err != nil {
		return fmt.Errorf("conexão: %w", err)
	}
	defer c.Close()
	if tc, ok := c.(*tls.Conn); ok {
		if p := tc.ConnectionState().NegotiatedProtocol; p != "h2" {
			return fmt.Errorf("servidor não negociou h2 (ALPN=%q) — use -sync lastbyte", p)
		}
	}

	if _, err := io.WriteString(c, http2.ClientPreface); err != nil {
		return err
	}
	fr := http2.NewFramer(c, c)
	fr.ReadMetaHeaders = hpack.NewDecoder(65536, nil)
	fr.SetMaxReadFrameSize(1 << 20)

	var wmu sync.Mutex
	escrever := func(f func() error) error {
		wmu.Lock()
		defer wmu.Unlock()
		return f()
	}
	if err := escrever(func() error {
		return fr.WriteSettings(
			http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 22},
			http2.Setting{ID: http2.SettingEnablePush, Val: 0},
		)
	}); err != nil {
		return err
	}
	_ = escrever(func() error { return fr.WriteWindowUpdate(0, 1<<24) })

	lote := fim - ini
	sts := make(map[uint32]*stream, lote)
	var smu sync.Mutex
	restam := lote
	feito := make(chan struct{})
	fluxo := novoFluxo()

	var cfgMu sync.Mutex
	maxFrame := uint32(16384)
	var maxStreams uint32
	settingsRecebido := make(chan struct{})
	var umaVez sync.Once
	pongs := make(chan uint64, 4)

	go func() {
		for {
			f, err := fr.ReadFrame()
			if err != nil {
				fluxo.falhar(err)
				smu.Lock()
				for _, s := range sts {
					if !s.pronto {
						s.pronto, s.erro, restam = true, "leitura: "+err.Error(), restam-1
					}
				}
				smu.Unlock()
				umaVez.Do(func() { close(settingsRecebido) })
				close(feito)
				return
			}
			switch f := f.(type) {
			case *http2.SettingsFrame:
				if !f.IsAck() {
					cfgMu.Lock()
					if v, ok := f.Value(http2.SettingMaxConcurrentStreams); ok {
						maxStreams = v
					}
					if v, ok := f.Value(http2.SettingMaxFrameSize); ok && v >= 16384 {
						maxFrame = v
					}
					cfgMu.Unlock()
					if v, ok := f.Value(http2.SettingInitialWindowSize); ok {
						fluxo.ajustarInicial(int64(v))
					}
					_ = escrever(func() error { return fr.WriteSettingsAck() })
					umaVez.Do(func() { close(settingsRecebido) })
				}
			case *http2.WindowUpdateFrame:
				fluxo.creditar(f.StreamID, int64(f.Increment))
			case *http2.PingFrame:
				if f.IsAck() {
					select {
					case pongs <- binary.BigEndian.Uint64(f.Data[:]):
					default:
					}
				} else {
					_ = escrever(func() error { return fr.WritePing(true, f.Data) })
				}
			case *http2.MetaHeadersFrame:
				smu.Lock()
				if s := sts[f.StreamID]; s != nil {
					s.status, _ = strconv.Atoi(f.PseudoValue("status"))
					s.hdrs = http.Header{}
					for _, hf := range f.RegularFields() {
						s.hdrs.Add(hf.Name, hf.Value)
					}
					if f.StreamEnded() {
						s.fim, s.pronto, restam = time.Now(), true, restam-1
					}
				}
				smu.Unlock()
			case *http2.DataFrame:
				d := f.Data()
				smu.Lock()
				if s := sts[f.StreamID]; s != nil {
					s.tam += len(d)
					if len(s.corpo) < o.maxBody {
						s.corpo = append(s.corpo, d[:min(len(d), o.maxBody-len(s.corpo))]...)
					}
					if f.StreamEnded() {
						s.fim, s.pronto, restam = time.Now(), true, restam-1
					}
				}
				smu.Unlock()
				if len(d) > 0 {
					_ = escrever(func() error { return fr.WriteWindowUpdate(0, uint32(len(d))) })
				}
			case *http2.RSTStreamFrame:
				smu.Lock()
				if s := sts[f.StreamID]; s != nil && !s.pronto {
					s.erro = "RST_STREAM: " + f.ErrCode.String()
					s.fim, s.pronto, restam = time.Now(), true, restam-1
				}
				smu.Unlock()
			case *http2.GoAwayFrame:
				smu.Lock()
				for _, s := range sts {
					if !s.pronto {
						s.erro = "GOAWAY: " + f.ErrCode.String()
						s.pronto, restam = true, restam-1
					}
				}
				smu.Unlock()
			}
			smu.Lock()
			acabou := restam == 0
			smu.Unlock()
			if acabou {
				close(feito)
				return
			}
		}
	}()

	select {
	case <-settingsRecebido:
	case <-time.After(min64(o.timeout, 5*time.Second)):
	}
	cfgMu.Lock()
	mf, ms := int(maxFrame), maxStreams
	cfgMu.Unlock()
	fluxo.mu.Lock()
	jan := fluxo.inicial
	fluxo.mu.Unlock()
	if o.verbose && !jsonOut {
		fmt.Printf("h2     : quadro máx %d · streams máx %d · janela %d\n", mf, ms, jan)
	}
	emit("h2", evt{"max_frame": mf, "max_streams": ms, "janela_inicial": jan})
	if ms > 0 && uint32(lote) > ms {
		aviso(fmt.Sprintf("o servidor aceita %d streams simultâneos e o lote tem %d: "+
			"os excedentes saem fora do pacote — rode com -c %d", ms, lote, ms))
	}

	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	corpos := make(map[uint32][]byte, lote)
	ordem := make([]uint32, 0, lote)
	var id uint32 = 1
	for k := 0; k < lote; k++ {
		idx := ini + k
		r := reqs[idx%len(reqs)]
		corpo := corpoDe(r, o, idx+1)
		hbuf.Reset()
		enc.WriteField(hpack.HeaderField{Name: ":method", Value: r.Method})
		enc.WriteField(hpack.HeaderField{Name: ":authority", Value: r.Host})
		enc.WriteField(hpack.HeaderField{Name: ":scheme", Value: r.Scheme})
		enc.WriteField(hpack.HeaderField{Name: ":path", Value: subst(r.Path, idx+1)})
		for _, h := range r.Headers {
			enc.WriteField(hpack.HeaderField{Name: strings.ToLower(h.K), Value: subst(h.V, idx+1)})
		}
		enc.WriteField(hpack.HeaderField{Name: "content-length", Value: strconv.Itoa(len(corpo))})
		bloco := append([]byte(nil), hbuf.Bytes()...)

		smu.Lock()
		sts[id] = &stream{idx: idx}
		smu.Unlock()
		fluxo.novoStream(id)
		corpos[id] = corpo
		ordem = append(ordem, id)

		if err := escreverBloco(fr, escrever, id, bloco, mf); err != nil {
			return err
		}
		if len(corpo) > 1 {
			if err := escreverDados(fr, escrever, fluxo, id, corpo[:len(corpo)-1], mf); err != nil {
				return err
			}
		}
		id += 2
	}

	const marca uint64 = 0x7261636572303031
	var dados [8]byte
	binary.BigEndian.PutUint64(dados[:], marca)
	confirmado := false
	if err := escrever(func() error { return fr.WritePing(false, dados) }); err == nil {
		select {
		case <-pongs:
			confirmado = true
		case <-time.After(min64(o.timeout, 5*time.Second)):
		case <-feito:
		}
	}
	if !confirmado {
		aviso("o servidor não confirmou o PING antes do disparo; a sincronia pode estar frouxa")
	}

	time.Sleep(o.aquece)

	var pacote bytes.Buffer
	f2 := http2.NewFramer(&pacote, nil)
	for _, sid := range ordem {
		corpo := corpos[sid]
		var ultimo []byte
		if len(corpo) > 0 {
			ultimo = corpo[len(corpo)-1:]
			if err := fluxo.pegar(sid, 1); err != nil {
				return fmt.Errorf("a conexão caiu antes do disparo (%v) — o servidor "+
					"recusou algo do que foi enviado; rode com -v para ver os limites "+
					"anunciados", err)
			}
		}
		if err := f2.WriteData(sid, true, ultimo); err != nil {
			return err
		}
	}
	if pacote.Len() > 1400 {
		aviso(fmt.Sprintf("o disparo tem %d bytes e provavelmente não cabe num pacote "+
			"(MTU ~1500): reduza -c para ~%d", pacote.Len(), 1400/(pacote.Len()/lote+1)))
	}
	wmu.Lock()
	t0 := time.Now()
	_, werr := c.Write(pacote.Bytes())
	wmu.Unlock()
	if werr != nil {
		return werr
	}

	select {
	case <-feito:
	case <-time.After(o.timeout):
	}

	smu.Lock()
	for _, s := range sts {
		var d time.Duration
		if !s.fim.IsZero() {
			d = s.fim.Sub(t0)
		}
		if !s.pronto && s.erro == "" {
			s.erro = "timeout"
		}
		res[s.idx] = resultado{
			N: s.idx + 1, Fonte: s.idx % len(reqs), Status: s.status, Len: s.tam,
			Corpo: s.corpo, Cabec: s.hdrs, Erro: s.erro, Espera: d, Total: d,
		}
	}
	smu.Unlock()
	return nil
}

func escreverBloco(fr *http2.Framer, escrever func(func() error) error, id uint32, bloco []byte, maxFrame int) error {
	primeiro := min(len(bloco), maxFrame)
	if err := escrever(func() error {
		return fr.WriteHeaders(http2.HeadersFrameParam{
			StreamID: id, BlockFragment: bloco[:primeiro],
			EndHeaders: primeiro == len(bloco), EndStream: false,
		})
	}); err != nil {
		return err
	}
	for i := primeiro; i < len(bloco); {
		j := min(i+maxFrame, len(bloco))
		fim := j == len(bloco)
		pedaco := bloco[i:j]
		if err := escrever(func() error { return fr.WriteContinuation(id, fim, pedaco) }); err != nil {
			return err
		}
		i = j
	}
	return nil
}

func escreverDados(fr *http2.Framer, escrever func(func() error) error, fluxo *controleFluxo, id uint32, corpo []byte, maxFrame int) error {
	for i := 0; i < len(corpo); {
		j := min(i+maxFrame, len(corpo))
		pedaco := corpo[i:j]
		if err := fluxo.pegar(id, int64(len(pedaco))); err != nil {
			return err
		}
		if err := escrever(func() error { return fr.WriteData(id, false, pedaco) }); err != nil {
			return err
		}
		i = j
	}
	return nil
}

func min64(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

var _ = sort.Ints
