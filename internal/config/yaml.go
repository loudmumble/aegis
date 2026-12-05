package config

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// LoadDotEnv reads a .env file (if present) and returns parsed KEY=VALUE pairs
// without mutating process environment variables.
func LoadDotEnv(path string) map[string]string {
	result := make(map[string]string)
	f, err := os.Open(path)
	if err != nil {
		return result
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "export ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			val = val[1 : len(val)-1]
		}
		result[key] = val
	}
	return result
}

// ParseYAMLOrJSON parses either JSON or YAML into a generic map[string]interface{}.
func ParseYAMLOrJSON(data []byte) (map[string]interface{}, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return map[string]interface{}{}, nil
	}
	if strings.HasPrefix(trimmed, "{") {
		var out map[string]interface{}
		if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
			return nil, err
		}
		return out, nil
	}
	return ParseYAML(trimmed)
}

type yamlLine struct {
	indent int
	text   string
	lineNo int
}

// ParseYAML parses a YAML mapping document (nested maps, lists, scalars, comments)
// into a map[string]interface{} with zero external dependencies.
func ParseYAML(input string) (map[string]interface{}, error) {
	rawLines := strings.Split(input, "\n")
	lines := make([]yamlLine, 0, len(rawLines))
	for i, raw := range rawLines {
		raw = strings.TrimRight(raw, "\r")
		stripped := stripYAMLComment(raw)
		if strings.TrimSpace(stripped) == "" || strings.TrimSpace(stripped) == "---" || strings.TrimSpace(stripped) == "..." {
			continue
		}
		indent := 0
		for _, ch := range stripped {
			if ch == ' ' {
				indent++
			} else if ch == '\t' {
				return nil, fmt.Errorf("yaml line %d: tab indentation not allowed", i+1)
			} else {
				break
			}
		}
		lines = append(lines, yamlLine{
			indent: indent,
			text:   strings.TrimSpace(stripped),
			lineNo: i + 1,
		})
	}
	if len(lines) == 0 {
		return map[string]interface{}{}, nil
	}
	val, _, err := parseYAMLBlock(lines, 0, lines[0].indent)
	if err != nil {
		return nil, err
	}
	m, ok := val.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("yaml root must be a mapping")
	}
	return m, nil
}

func parseYAMLBlock(lines []yamlLine, idx int, baseIndent int) (interface{}, int, error) {
	if idx >= len(lines) {
		return nil, idx, nil
	}
	if strings.HasPrefix(lines[idx].text, "- ") || lines[idx].text == "-" {
		return parseYAMLList(lines, idx, baseIndent)
	}
	return parseYAMLMap(lines, idx, baseIndent)
}

func parseYAMLList(lines []yamlLine, idx int, baseIndent int) ([]interface{}, int, error) {
	var items []interface{}
	for idx < len(lines) {
		line := lines[idx]
		if line.indent < baseIndent {
			break
		}
		if line.indent > baseIndent {
			return nil, idx, fmt.Errorf("yaml line %d: unexpected indentation in list", line.lineNo)
		}
		if !strings.HasPrefix(line.text, "- ") && line.text != "-" {
			break
		}
		rest := strings.TrimSpace(strings.TrimPrefix(line.text, "-"))
		idx++
		if rest == "" {
			if idx < len(lines) && lines[idx].indent > baseIndent {
				child, nextIdx, err := parseYAMLBlock(lines, idx, lines[idx].indent)
				if err != nil {
					return nil, nextIdx, err
				}
				items = append(items, child)
				idx = nextIdx
			} else {
				items = append(items, nil)
			}
			continue
		}
		if k, v, ok := splitYAMLKeyValue(rest); ok {
			itemMap := map[string]interface{}{k: parseYAMLScalar(v)}
			if idx < len(lines) && lines[idx].indent > baseIndent {
				child, nextIdx, err := parseYAMLMap(lines, idx, lines[idx].indent)
				if err != nil {
					return nil, nextIdx, err
				}
				for ck, cv := range child {
					itemMap[ck] = cv
				}
				idx = nextIdx
			}
			items = append(items, itemMap)
			continue
		}
		items = append(items, parseYAMLScalar(rest))
	}
	return items, idx, nil
}

func parseYAMLMap(lines []yamlLine, idx int, baseIndent int) (map[string]interface{}, int, error) {
	result := make(map[string]interface{})
	for idx < len(lines) {
		line := lines[idx]
		if line.indent < baseIndent {
			break
		}
		if line.indent > baseIndent {
			return nil, idx, fmt.Errorf("yaml line %d: unexpected indentation", line.lineNo)
		}
		if strings.HasPrefix(line.text, "- ") || line.text == "-" {
			break
		}
		key, valStr, ok := splitYAMLKeyValue(line.text)
		if !ok {
			return nil, idx, fmt.Errorf("yaml line %d: expected key: value, got %q", line.lineNo, line.text)
		}
		idx++
		if valStr == "" {
			if idx < len(lines) && lines[idx].indent > baseIndent {
				child, nextIdx, err := parseYAMLBlock(lines, idx, lines[idx].indent)
				if err != nil {
					return nil, nextIdx, err
				}
				result[key] = child
				idx = nextIdx
			} else {
				result[key] = nil
			}
		} else {
			result[key] = parseYAMLScalar(valStr)
		}
	}
	return result, idx, nil
}

func splitYAMLKeyValue(s string) (string, string, bool) {
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case ':':
			if !inSingle && !inDouble {
				if i+1 == len(s) || s[i+1] == ' ' {
					key := strings.TrimSpace(s[:i])
					key = strings.Trim(key, `"'`)
					val := strings.TrimSpace(s[i+1:])
					return key, val, key != ""
				}
			}
		}
	}
	return "", "", false
}

func stripYAMLComment(s string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble && (i == 0 || s[i-1] == ' ') {
				return s[:i]
			}
		}
	}
	return s
}

func parseYAMLScalar(s string) interface{} {
	s = strings.TrimSpace(s)
	if s == "" || s == "null" || s == "~" {
		return nil
	}
	if s == "{}" {
		return map[string]interface{}{}
	}
	if s == "[]" {
		return []interface{}{}
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		inner := strings.TrimSpace(s[1 : len(s)-1])
		if inner == "" {
			return []interface{}{}
		}
		parts := splitInlineList(inner)
		arr := make([]interface{}, 0, len(parts))
		for _, p := range parts {
			arr = append(arr, parseYAMLScalar(p))
		}
		return arr
	}
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	lower := strings.ToLower(s)
	if lower == "true" {
		return true
	}
	if lower == "false" {
		return false
	}
	if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
		return iv
	}
	if fv, err := strconv.ParseFloat(s, 64); err == nil {
		return fv
	}
	return s
}

func splitInlineList(s string) []string {
	var parts []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			cur.WriteByte(ch)
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
			cur.WriteByte(ch)
		} else if ch == ',' && !inSingle && !inDouble {
			parts = append(parts, strings.TrimSpace(cur.String()))
			cur.Reset()
		} else {
			cur.WriteByte(ch)
		}
	}
	if cur.Len() > 0 {
		parts = append(parts, strings.TrimSpace(cur.String()))
	}
	return parts
}
