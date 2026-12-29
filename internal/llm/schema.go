package llm

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// maxDepth bounds nesting in both schemas and answers so hostile input cannot exhaust the stack.
const maxDepth = 64

// Schema is a compiled JSON Schema subset. Unknown keywords fail compilation rather than being silently skipped, and an
// object schema (type object, or properties declared) without additionalProperties rejects extra properties.
type Schema struct {
	types     []string
	props     map[string]*Schema
	required  []string
	extraOK   bool
	extra     *Schema
	items     *Schema
	enum      []any
	hasConst  bool
	constant  any
	minLength *int
	maxLength *int
	pattern   *regexp.Regexp
	minimum   *big.Rat
	maximum   *big.Rat
	minItems  *int
	maxItems  *int
}

var schemaTypes = []string{"object", "array", "string", "integer", "number", "boolean", "null"}

var annotationKeys = []string{"$schema", "$id", "title", "description", "examples", "default", "format"}

// CompileSchema parses a schema using type, properties, required, additionalProperties, items, enum, const,
// minLength, maxLength, pattern, minimum, maximum, minItems and maxItems; title, description, format and
// similar annotations are accepted and ignored.
func CompileSchema(raw json.RawMessage) (*Schema, error) {
	v, err := parseStrict(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSchema, err)
	}
	s, err := compile(v, "#", 0)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSchema, err)
	}
	return s, nil
}

func compile(v any, path string, depth int) (*Schema, error) {
	if depth > maxDepth {
		return nil, fmt.Errorf("%s: nested too deeply", path)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s: schema must be an object", path)
	}
	s := &Schema{}
	_, extraSet := m["additionalProperties"]
	for k, val := range m {
		var err error
		switch k {
		case "type":
			s.types, err = compileTypes(val)
		case "properties":
			s.props, err = compileProps(val, path, depth)
		case "required":
			s.required, err = stringList(val)
		case "additionalProperties":
			switch x := val.(type) {
			case bool:
				s.extraOK = x
			default:
				s.extra, err = compile(x, path+"/additionalProperties", depth+1)
				s.extraOK = err == nil
			}
		case "items":
			s.items, err = compile(val, path+"/items", depth+1)
		case "enum":
			list, ok := val.([]any)
			if !ok || len(list) == 0 {
				err = errors.New("enum must be a non-empty array")
			}
			s.enum = list
		case "const":
			s.hasConst, s.constant = true, val
		case "minLength":
			s.minLength, err = count(val)
		case "maxLength":
			s.maxLength, err = count(val)
		case "minItems":
			s.minItems, err = count(val)
		case "maxItems":
			s.maxItems, err = count(val)
		case "minimum":
			s.minimum, err = rat(val)
		case "maximum":
			s.maximum, err = rat(val)
		case "pattern":
			p, ok := val.(string)
			if !ok {
				err = errors.New("pattern must be a string")
				break
			}
			s.pattern, err = regexp.Compile(p)
		default:
			if !slices.Contains(annotationKeys, k) {
				err = errors.New("unsupported keyword")
			}
		}
		if err != nil {
			return nil, fmt.Errorf("%s/%s: %v", path, k, err)
		}
	}
	// Only an object schema defaults to closed; an untyped {} accepts any value, objects of any shape included.
	if !extraSet && !slices.Contains(s.types, "object") && s.props == nil {
		s.extraOK = true
	}
	for _, r := range s.required {
		if s.props[r] == nil && !s.extraOK {
			return nil, fmt.Errorf("%s/required: %q is not a declared property", path, r)
		}
	}
	return s, nil
}

func compileTypes(v any) ([]string, error) {
	var ts []string
	switch x := v.(type) {
	case string:
		ts = []string{x}
	case []any:
		var err error
		if ts, err = stringList(x); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("type must be a string or array of strings")
	}
	if len(ts) == 0 {
		return nil, errors.New("type must not be empty")
	}
	for _, t := range ts {
		if !slices.Contains(schemaTypes, t) {
			return nil, fmt.Errorf("unknown type %q", t)
		}
	}
	return ts, nil
}

func compileProps(v any, path string, depth int) (map[string]*Schema, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("properties must be an object")
	}
	out := make(map[string]*Schema, len(m))
	for name, sub := range m {
		s, err := compile(sub, path+"/properties/"+name, depth+1)
		if err != nil {
			return nil, err
		}
		out[name] = s
	}
	return out, nil
}

func stringList(v any) ([]string, error) {
	list, ok := v.([]any)
	if !ok {
		return nil, errors.New("must be an array of strings")
	}
	out := make([]string, 0, len(list))
	for _, e := range list {
		s, ok := e.(string)
		if !ok || slices.Contains(out, s) {
			return nil, errors.New("must be an array of unique strings")
		}
		out = append(out, s)
	}
	return out, nil
}

func count(v any) (*int, error) {
	r, err := rat(v)
	if err != nil || !r.IsInt() || r.Sign() < 0 || !r.Num().IsInt64() || r.Num().Int64() > 1<<31 {
		return nil, errors.New("must be a non-negative integer")
	}
	n := int(r.Num().Int64())
	return &n, nil
}

func rat(v any) (*big.Rat, error) {
	n, ok := v.(json.Number)
	if !ok {
		return nil, errors.New("must be a number")
	}
	r, ok := new(big.Rat).SetString(n.String())
	if !ok {
		return nil, errors.New("must be a number")
	}
	return r, nil
}

// Validate parses raw strictly (no duplicate keys, one value) and checks it against the schema.
func (s *Schema) Validate(raw []byte) error {
	v, err := parseStrict(raw)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSchemaMismatch, err)
	}
	if err := s.check(v, "$"); err != nil {
		return fmt.Errorf("%w: %v", ErrSchemaMismatch, err)
	}
	return nil
}

func (s *Schema) check(v any, path string) error {
	if len(s.types) > 0 && !slices.ContainsFunc(s.types, func(t string) bool { return isType(v, t) }) {
		return fmt.Errorf("%s: want %s, got %s", path, strings.Join(s.types, " or "), typeName(v))
	}
	if s.hasConst && !equal(v, s.constant) {
		return fmt.Errorf("%s: does not match const", path)
	}
	if s.enum != nil && !slices.ContainsFunc(s.enum, func(e any) bool { return equal(v, e) }) {
		return fmt.Errorf("%s: not one of the allowed values", path)
	}
	switch x := v.(type) {
	case string:
		n := utf8.RuneCountInString(x)
		if s.minLength != nil && n < *s.minLength || s.maxLength != nil && n > *s.maxLength {
			return fmt.Errorf("%s: string length %d out of range", path, n)
		}
		if s.pattern != nil && !s.pattern.MatchString(x) {
			return fmt.Errorf("%s: does not match pattern", path)
		}
	case json.Number:
		r, ok := new(big.Rat).SetString(x.String())
		if !ok {
			return fmt.Errorf("%s: number out of range", path)
		}
		if s.minimum != nil && r.Cmp(s.minimum) < 0 || s.maximum != nil && r.Cmp(s.maximum) > 0 {
			return fmt.Errorf("%s: number out of range", path)
		}
	case []any:
		if s.minItems != nil && len(x) < *s.minItems || s.maxItems != nil && len(x) > *s.maxItems {
			return fmt.Errorf("%s: %d items out of range", path, len(x))
		}
		if s.items != nil {
			for i, e := range x {
				if err := s.items.check(e, fmt.Sprintf("%s[%d]", path, i)); err != nil {
					return err
				}
			}
		}
	case map[string]any:
		return s.checkObject(x, path)
	}
	return nil
}

func (s *Schema) checkObject(m map[string]any, path string) error {
	for _, r := range s.required {
		if _, ok := m[r]; !ok {
			return fmt.Errorf("%s: missing required property %q", path, r)
		}
	}
	for _, k := range slices.Sorted(func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}) {
		sub := s.props[k]
		if sub == nil {
			if !s.extraOK {
				return fmt.Errorf("%s: unexpected property %q", path, clip(k))
			}
			sub = s.extra
		}
		if sub != nil {
			if err := sub.check(m[k], path+"."+clip(k)); err != nil {
				return err
			}
		}
	}
	return nil
}

// clip keeps model-chosen keys from flooding error messages.
func clip(s string) string {
	if len(s) > 64 {
		return s[:64] + "..."
	}
	return s
}

func isType(v any, t string) bool {
	switch x := v.(type) {
	case nil:
		return t == "null"
	case bool:
		return t == "boolean"
	case string:
		return t == "string"
	case json.Number:
		if t == "number" {
			return true
		}
		r, ok := new(big.Rat).SetString(x.String())
		return t == "integer" && ok && r.IsInt()
	case []any:
		return t == "array"
	case map[string]any:
		return t == "object"
	}
	return false
}

func typeName(v any) string {
	for _, t := range schemaTypes {
		if t != "integer" && isType(v, t) {
			return t
		}
	}
	return "unknown"
}

func equal(a, b any) bool {
	switch x := a.(type) {
	case json.Number:
		y, ok := b.(json.Number)
		if !ok {
			return false
		}
		ra, ok1 := new(big.Rat).SetString(x.String())
		rb, ok2 := new(big.Rat).SetString(y.String())
		return ok1 && ok2 && ra.Cmp(rb) == 0
	case []any:
		y, ok := b.([]any)
		return ok && slices.EqualFunc(x, y, equal)
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for k, xv := range x {
			yv, ok := y[k]
			if !ok || !equal(xv, yv) {
				return false
			}
		}
		return true
	default:
		return a == b
	}
}

// parseStrict decodes exactly one JSON value, rejecting duplicate object keys, which parsers resolve differently.
func parseStrict(b []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	v, err := parseValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data after JSON value")
	}
	return v, nil
}

func parseValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxDepth {
		return nil, errors.New("JSON nested too deeply")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("invalid JSON: %v", err)
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			m := map[string]any{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, fmt.Errorf("invalid JSON: %v", err)
				}
				k, ok := kt.(string)
				if !ok {
					return nil, errors.New("invalid JSON object key")
				}
				if _, dup := m[k]; dup {
					return nil, fmt.Errorf("duplicate key %q", clip(k))
				}
				if m[k], err = parseValue(dec, depth+1); err != nil {
					return nil, err
				}
			}
			_, err := dec.Token()
			return m, err
		case '[':
			list := []any{}
			for dec.More() {
				e, err := parseValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				list = append(list, e)
			}
			_, err := dec.Token()
			return list, err
		}
		return nil, errors.New("invalid JSON")
	case json.Number:
		if err := checkNumber(t.String()); err != nil {
			return nil, err
		}
		return t, nil
	default:
		return t, nil
	}
}

const (
	// maxNumberLen and maxExponent keep big.Rat from expanding a number like 1e999999 into a huge integer.
	maxNumberLen = 64
	maxExponent  = 400
)

func checkNumber(n string) error {
	if len(n) > maxNumberLen {
		return fmt.Errorf("number longer than %d characters", maxNumberLen)
	}
	if i := strings.IndexAny(n, "eE"); i >= 0 {
		exp, err := strconv.Atoi(n[i+1:])
		if err != nil || exp < -maxExponent || exp > maxExponent {
			return fmt.Errorf("number exponent beyond ±%d", maxExponent)
		}
	}
	return nil
}
