package main

import (
	"fmt"
	"strings"
)

type filterParser struct {
	s   string
	pos int
}

func parseFilter(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		s = "(objectClass=*)"
	}
	if !strings.HasPrefix(s, "(") {
		s = "(" + s + ")"
	}
	p := &filterParser{s: s}
	f, err := p.parse()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.s) {
		return nil, fmt.Errorf("lixo após o filtro na posição %d", p.pos)
	}
	return f, nil
}

func (p *filterParser) parse() ([]byte, error) {
	if p.pos >= len(p.s) || p.s[p.pos] != '(' {
		return nil, fmt.Errorf("esperava '(' na posição %d", p.pos)
	}
	p.pos++
	if p.pos >= len(p.s) {
		return nil, fmt.Errorf("filtro incompleto")
	}
	var out []byte
	var err error
	switch p.s[p.pos] {
	case '&':
		out, err = p.parseSet(0)
	case '|':
		out, err = p.parseSet(1)
	case '!':
		p.pos++
		var inner []byte
		inner, err = p.parse()
		if err == nil {
			out = berCtx(2, true, inner)
		}
	default:
		out, err = p.parseItem()
	}
	if err != nil {
		return nil, err
	}
	if p.pos >= len(p.s) || p.s[p.pos] != ')' {
		return nil, fmt.Errorf("esperava ')' na posição %d", p.pos)
	}
	p.pos++
	return out, nil
}

func (p *filterParser) parseSet(ctxTag int) ([]byte, error) {
	p.pos++
	var content []byte
	count := 0
	for p.pos < len(p.s) && p.s[p.pos] == '(' {
		sub, err := p.parse()
		if err != nil {
			return nil, err
		}
		content = append(content, sub...)
		count++
	}
	if count == 0 {
		return nil, fmt.Errorf("&/| sem sub-filtros")
	}
	return berCtx(ctxTag, true, content), nil
}

func (p *filterParser) parseItem() ([]byte, error) {
	start := p.pos
	for p.pos < len(p.s) && p.s[p.pos] != ')' {
		p.pos++
	}
	item := p.s[start:p.pos]

	for _, op := range []struct {
		sym string
		tag int
	}{{">=", 5}, {"<=", 6}, {"~=", 8}} {
		if i := strings.Index(item, op.sym); i > 0 {
			attr := item[:i]
			val := item[i+2:]
			return berCtx(op.tag, true, concat(berString(attr), berString(unescape(val)))), nil
		}
	}
	i := strings.IndexByte(item, '=')
	if i <= 0 {
		return nil, fmt.Errorf("assertion inválida: %q", item)
	}
	attr := item[:i]
	val := item[i+1:]

	if val == "*" {
		return berCtx(7, false, []byte(attr)), nil
	}
	if strings.Contains(val, "*") {
		return p.substrings(attr, val), nil
	}
	return berCtx(3, true, concat(berString(attr), berString(unescape(val)))), nil
}

func (p *filterParser) substrings(attr, val string) []byte {
	parts := strings.Split(val, "*")
	var subs []byte
	for idx, part := range parts {
		if part == "" {
			continue
		}
		var tag int
		switch {
		case idx == 0:
			tag = 0
		case idx == len(parts)-1:
			tag = 2
		default:
			tag = 1
		}
		subs = append(subs, berCtx(tag, false, []byte(unescape(part)))...)
	}
	return berCtx(4, true, concat(berString(attr), berSequence(subs)))
}

func unescape(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+2 < len(s) {
			var v int
			if _, err := fmt.Sscanf(s[i+1:i+3], "%02x", &v); err == nil {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
