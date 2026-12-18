package llm

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

var (
	reFence  = regexp.MustCompile("(?s)```(?:tool_calls|json)?[ \t]*\r?\n(.*?)```")
	reInvoke = regexp.MustCompile(`(?s)<invoke\s+name="([^"]+)"\s*>(.*?)</invoke>`)
	reParam  = regexp.MustCompile(`(?s)<parameter\s+name="([^"]+)"\s*>(.*?)</parameter>`)

	reDSMLAny  = regexp.MustCompile(`<\x{FF5C}[^<>]*\x{FF5C}>`)
	reDSMLCall = regexp.MustCompile(`(?s)<\x{FF5C}[^<>]*call[^<>]*begin[^<>]*\x{FF5C}>(.*?)<\x{FF5C}[^<>]*call[^<>]*end[^<>]*\x{FF5C}>`)
	reDSMLSep  = regexp.MustCompile(`<\x{FF5C}[^<>]*sep[^<>]*\x{FF5C}>\s*([A-Za-z0-9_.\-]+)`)
)

func ExtractToolCalls(content string) []ToolCall {
	if content == "" {
		return nil
	}
	return extractToolCalls(content, true)
}

func LooksLikeToolCallFence(content string) bool {
	if content == "" {
		return false
	}
	if strings.Contains(content, "```tool_calls") {
		return true
	}
	if strings.ContainsRune(content, '｜') {
		return true
	}
	if reInvoke.MatchString(content) {
		return true
	}
	for _, m := range reFence.FindAllStringSubmatch(content, -1) {
		in := m[1]
		if strings.Contains(in, `"tool_calls"`) ||
			(strings.Contains(in, `"name"`) && strings.Contains(in, `"arguments"`)) {
			return true
		}
	}
	if t := strings.TrimSpace(content); strings.HasPrefix(t, "[") || strings.HasPrefix(t, "{") {
		if strings.Contains(t, `"name"`) && strings.Contains(t, `"arguments"`) {
			return true
		}
	}
	return false
}

func extractToolCalls(content string, tryDSML bool) []ToolCall {
	var candidates []string
	for _, m := range reFence.FindAllStringSubmatch(content, -1) {
		candidates = append(candidates, m[1])
	}
	if t := strings.TrimSpace(content); strings.HasPrefix(t, "[") || strings.HasPrefix(t, "{") {
		candidates = append(candidates, t)
	}
	for _, c := range candidates {
		if calls := parseCalls(c); len(calls) > 0 {
			return calls
		}
	}
	if calls := parseXMLCalls(content); len(calls) > 0 {
		return calls
	}
	if tryDSML {
		if calls := parseDSMLCalls(content); len(calls) > 0 {
			return calls
		}
		if reDSMLAny.MatchString(content) {
			cleaned := reDSMLAny.ReplaceAllString(content, "\n")
			if calls := extractToolCalls(cleaned, false); len(calls) > 0 {
				return calls
			}
		}
	}
	if calls := parseMangledCalls(content); len(calls) > 0 {
		return calls
	}
	return nil
}

func parseDSMLCalls(content string) []ToolCall {
	if !strings.ContainsRune(content, '｜') {
		return nil
	}
	var out []ToolCall
	for i, b := range reDSMLCall.FindAllStringSubmatch(content, -1) {
		inner := b[1]
		m := reDSMLSep.FindStringSubmatch(inner)
		if m == nil {
			continue
		}
		name := strings.TrimSpace(m[1])
		if name == "" {
			continue
		}
		args := firstJSONBlock(inner)
		if strings.TrimSpace(args) == "" {
			args = "{}"
		}
		out = append(out, ToolCall{
			ID:       fmt.Sprintf("extracted_dsml_%d", i),
			Type:     "function",
			Function: FunctionCall{Name: name, Arguments: args},
		})
	}
	return out
}

func parseMangledCalls(content string) []ToolCall {
	for _, f := range balancedFragments(content, 8) {
		if strings.HasPrefix(f, "[") || strings.Contains(f, `"tool_calls"`) ||
			(strings.Contains(f, `"name"`) && strings.Contains(f, `"arguments"`)) {
			if calls := parseCalls(f); len(calls) > 0 {
				return calls
			}
		}
	}
	return nil
}

func firstJSONBlock(s string) string {
	if m := reFence.FindStringSubmatch(s); m != nil {
		if b := firstBalanced(m[1]); b != "" {
			return b
		}
		return strings.TrimSpace(m[1])
	}
	return firstBalanced(s)
}

func firstBalanced(s string) string {
	i := strings.IndexAny(s, "{[")
	if i < 0 {
		return ""
	}
	return balancedAt(s, i)
}

func balancedFragments(s string, max int) []string {
	var out []string
	for i := 0; i < len(s) && len(out) < max; {
		k := strings.IndexAny(s[i:], "{[")
		if k < 0 {
			break
		}
		k += i
		frag := balancedAt(s, k)
		if frag == "" {
			i = k + 1
			continue
		}
		out = append(out, frag)
		i = k + len(frag)
	}
	return out
}

func balancedAt(s string, i int) string {
	if i < 0 || i >= len(s) {
		return ""
	}
	open := s[i]
	var clos byte
	switch open {
	case '{':
		clos = '}'
	case '[':
		clos = ']'
	default:
		return ""
	}
	depth, inStr, esc := 0, false, false
	for j := i; j < len(s); j++ {
		c := s[j]
		if inStr {
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case open:
			depth++
		case clos:
			depth--
			if depth == 0 {
				return s[i : j+1]
			}
		}
	}
	return ""
}

func parseXMLCalls(content string) []ToolCall {
	var out []ToolCall
	for i, m := range reInvoke.FindAllStringSubmatch(content, -1) {
		name := strings.TrimSpace(m[1])
		if name == "" {
			continue
		}
		out = append(out, ToolCall{
			ID:       fmt.Sprintf("extracted_xml_%d", i),
			Type:     "function",
			Function: FunctionCall{Name: name, Arguments: xmlArgsToJSON(m[2])},
		})
	}
	return out
}

func xmlArgsToJSON(body string) string {
	var sb strings.Builder
	sb.WriteString("{")
	first := true
	for _, pm := range reParam.FindAllStringSubmatch(body, -1) {
		key := pm[1]
		val := strings.Trim(pm[2], "\r\n")
		if !first {
			sb.WriteString(",")
		}
		first = false
		kb, _ := json.Marshal(key)
		sb.Write(kb)
		sb.WriteString(":")
		if tv := strings.TrimSpace(val); looksJSON(tv) && json.Valid([]byte(tv)) {
			sb.WriteString(tv)
		} else {
			vb, _ := json.Marshal(val)
			sb.Write(vb)
		}
	}
	sb.WriteString("}")
	return sb.String()
}

func looksJSON(s string) bool {
	if s == "" {
		return false
	}
	switch s[0] {
	case '{', '[':
		return true
	}
	switch s {
	case "true", "false", "null":
		return true
	}
	var n json.Number
	return json.Unmarshal([]byte(s), &n) == nil
}

type rawCall struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

func parseCalls(s string) []ToolCall {
	s = strings.TrimSpace(s)
	var obj struct {
		ToolCalls []rawCall `json:"tool_calls"`
	}
	if json.Unmarshal([]byte(s), &obj) == nil && len(obj.ToolCalls) > 0 {
		return build(obj.ToolCalls)
	}
	var arr []rawCall
	if json.Unmarshal([]byte(s), &arr) == nil && len(arr) > 0 {
		return build(arr)
	}
	var one rawCall
	if json.Unmarshal([]byte(s), &one) == nil && one.Name != "" {
		return build([]rawCall{one})
	}
	return nil
}

func build(raws []rawCall) []ToolCall {
	var out []ToolCall
	for i, r := range raws {
		if r.Name == "" {
			continue
		}
		args := strings.TrimSpace(string(r.Arguments))
		if args == "" || args == "null" {
			args = "{}"
		}
		if len(args) > 1 && args[0] == '"' {
			var unq string
			if json.Unmarshal([]byte(args), &unq) == nil {
				args = unq
			}
		}
		out = append(out, ToolCall{
			ID:       fmt.Sprintf("extracted_%d", i),
			Type:     "function",
			Function: FunctionCall{Name: r.Name, Arguments: args},
		})
	}
	return out
}
