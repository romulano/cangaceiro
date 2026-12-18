package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strconv"
	"time"
)

type D []E

type E struct {
	K string
	V any
}

type binVal struct {
	sub  byte
	data []byte
}

func appendCString(b []byte, s string) []byte {
	b = append(b, s...)
	return append(b, 0)
}

func appendString(b []byte, s string) []byte {
	b = binary.LittleEndian.AppendUint32(b, uint32(len(s)+1))
	b = append(b, s...)
	return append(b, 0)
}

func encodeDoc(d D) []byte {
	body := []byte{}
	for _, e := range d {
		body = encodeElem(body, e.K, e.V)
	}
	out := make([]byte, 0, len(body)+5)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(body)+5))
	out = append(out, body...)
	return append(out, 0)
}

func encodeElem(b []byte, k string, v any) []byte {
	switch x := v.(type) {
	case nil:
		b = append(b, 0x0A)
		return appendCString(b, k)
	case string:
		b = append(b, 0x02)
		b = appendCString(b, k)
		return appendString(b, x)
	case bool:
		b = append(b, 0x08)
		b = appendCString(b, k)
		if x {
			return append(b, 1)
		}
		return append(b, 0)
	case int:
		return encodeElem(b, k, int32(x))
	case int32:
		b = append(b, 0x10)
		b = appendCString(b, k)
		return binary.LittleEndian.AppendUint32(b, uint32(x))
	case int64:
		b = append(b, 0x12)
		b = appendCString(b, k)
		return binary.LittleEndian.AppendUint64(b, uint64(x))
	case float64:
		b = append(b, 0x01)
		b = appendCString(b, k)
		return binary.LittleEndian.AppendUint64(b, math.Float64bits(x))
	case binVal:
		b = append(b, 0x05)
		b = appendCString(b, k)
		b = binary.LittleEndian.AppendUint32(b, uint32(len(x.data)))
		b = append(b, x.sub)
		return append(b, x.data...)
	case D:
		b = append(b, 0x03)
		b = appendCString(b, k)
		return append(b, encodeDoc(x)...)
	case []any:
		b = append(b, 0x04)
		b = appendCString(b, k)
		arr := D{}
		for i, it := range x {
			arr = append(arr, E{strconv.Itoa(i), it})
		}
		return append(b, encodeDoc(arr)...)
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		sub := D{}
		for _, kk := range keys {
			sub = append(sub, E{kk, x[kk]})
		}
		b = append(b, 0x03)
		b = appendCString(b, k)
		return append(b, encodeDoc(sub)...)
	default:
		b = append(b, 0x02)
		b = appendCString(b, k)
		return appendString(b, fmt.Sprint(x))
	}
}

type decErr struct{ msg string }

func (e decErr) Error() string { return e.msg }

func decodeDoc(b []byte) (map[string]any, []string, error) {
	if len(b) < 5 {
		return nil, nil, decErr{"documento truncado"}
	}
	n := int(binary.LittleEndian.Uint32(b))
	if n > len(b) || n < 5 {
		return nil, nil, decErr{fmt.Sprintf("tamanho declarado %d incompatível com %d bytes", n, len(b))}
	}
	out := map[string]any{}
	var ordem []string
	i := 4
	for i < n-1 {
		t := b[i]
		i++
		j := i
		for j < n && b[j] != 0 {
			j++
		}
		if j >= n {
			return out, ordem, decErr{"nome de campo sem terminador"}
		}
		key := string(b[i:j])
		i = j + 1
		v, ni, err := decodeVal(t, b, i, n)
		if err != nil {
			out[key] = "<ilegível: " + err.Error() + ">"
			ordem = append(ordem, key)
			return out, ordem, nil
		}
		out[key] = v
		ordem = append(ordem, key)
		i = ni
	}
	return out, ordem, nil
}

func decodeVal(t byte, b []byte, i, n int) (any, int, error) {
	need := func(k int) error {
		if i+k > n {
			return decErr{"valor truncado"}
		}
		return nil
	}
	switch t {
	case 0x01:
		if err := need(8); err != nil {
			return nil, i, err
		}
		return math.Float64frombits(binary.LittleEndian.Uint64(b[i:])), i + 8, nil
	case 0x02, 0x0D, 0x0E:
		if err := need(4); err != nil {
			return nil, i, err
		}
		l := int(binary.LittleEndian.Uint32(b[i:]))
		if l < 1 || i+4+l > n {
			return nil, i, decErr{"string truncada"}
		}
		return string(b[i+4 : i+4+l-1]), i + 4 + l, nil
	case 0x03, 0x04:
		if err := need(4); err != nil {
			return nil, i, err
		}
		l := int(binary.LittleEndian.Uint32(b[i:]))
		if l < 5 || i+l > n {
			return nil, i, decErr{"subdocumento truncado"}
		}
		sub, ordem, err := decodeDoc(b[i : i+l])
		if err != nil {
			return nil, i, err
		}
		if t == 0x04 {
			arr := make([]any, 0, len(ordem))
			for _, k := range ordem {
				arr = append(arr, sub[k])
			}
			return arr, i + l, nil
		}
		return sub, i + l, nil
	case 0x05:
		if err := need(5); err != nil {
			return nil, i, err
		}
		l := int(binary.LittleEndian.Uint32(b[i:]))
		if l < 0 || i+5+l > n {
			return nil, i, decErr{"binário truncado"}
		}
		return binVal{sub: b[i+4], data: append([]byte(nil), b[i+5:i+5+l]...)}, i + 5 + l, nil
	case 0x06, 0x0A:
		return nil, i, nil
	case 0x07:
		if err := need(12); err != nil {
			return nil, i, err
		}
		return "ObjectId(" + hex.EncodeToString(b[i:i+12]) + ")", i + 12, nil
	case 0x08:
		if err := need(1); err != nil {
			return nil, i, err
		}
		return b[i] != 0, i + 1, nil
	case 0x09:
		if err := need(8); err != nil {
			return nil, i, err
		}
		ms := int64(binary.LittleEndian.Uint64(b[i:]))
		return time.UnixMilli(ms).UTC().Format(time.RFC3339), i + 8, nil
	case 0x0B:
		j := i
		for j < n && b[j] != 0 {
			j++
		}
		k := j + 1
		for k < n && b[k] != 0 {
			k++
		}
		if k >= n {
			return nil, i, decErr{"regex truncada"}
		}
		return "/" + string(b[i:j]) + "/" + string(b[j+1:k]), k + 1, nil
	case 0x10:
		if err := need(4); err != nil {
			return nil, i, err
		}
		return int32(binary.LittleEndian.Uint32(b[i:])), i + 4, nil
	case 0x11:
		if err := need(8); err != nil {
			return nil, i, err
		}
		return "Timestamp(" + strconv.FormatUint(binary.LittleEndian.Uint64(b[i:]), 10) + ")", i + 8, nil
	case 0x12:
		if err := need(8); err != nil {
			return nil, i, err
		}
		return int64(binary.LittleEndian.Uint64(b[i:])), i + 8, nil
	case 0x13:
		if err := need(16); err != nil {
			return nil, i, err
		}
		return "Decimal128(0x" + hex.EncodeToString(b[i:i+16]) + ")", i + 16, nil
	case 0xFF, 0x7F:
		return nil, i, nil
	default:
		return nil, i, decErr{fmt.Sprintf("tipo BSON 0x%02x desconhecido", t)}
	}
}
