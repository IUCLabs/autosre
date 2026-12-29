package llm

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCompileSchemaRejects(t *testing.T) {
	cases := map[string]string{
		"not json":           `{`,
		"not object":         `[]`,
		"unknown keyword":    `{"type":"object","anyOf":[]}`,
		"unknown type":       `{"type":"map"}`,
		"empty enum":         `{"enum":[]}`,
		"bad pattern":        `{"type":"string","pattern":"("}`,
		"negative maxLength": `{"type":"string","maxLength":-1}`,
		"fraction maxItems":  `{"type":"array","maxItems":1.5}`,
		"undeclared req":     `{"type":"object","required":["a"]}`,
		"duplicate key":      `{"type":"object","type":"string"}`,
		"bad nested":         `{"type":"object","properties":{"a":{"type":"string","$ref":"#"}}}`,
		"too deep":           strings.Repeat(`{"items":`, maxDepth+2) + `{}` + strings.Repeat(`}`, maxDepth+2),
	}
	for name, s := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := CompileSchema(json.RawMessage(s)); !errors.Is(err, ErrInvalidSchema) {
				t.Fatalf("err = %v, want ErrInvalidSchema", err)
			}
		})
	}
}

func TestSchemaValidate(t *testing.T) {
	s, err := CompileSchema(json.RawMessage(`{
		"$schema": "https://json-schema.org/draft/2020-12/schema",
		"title": "finding",
		"type": "object",
		"properties": {
			"kind": {"const": "finding"},
			"count": {"type": "integer", "minimum": 0, "maximum": 10},
			"tags": {"type": "array", "items": {"type": "string", "pattern": "^[a-z]+$"}, "minItems": 1, "maxItems": 2},
			"note": {"type": ["string", "null"], "minLength": 2, "maxLength": 3},
			"meta": {"type": "object", "additionalProperties": {"type": "boolean"}}
		},
		"required": ["kind", "count", "tags"]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	ok := []string{
		`{"kind":"finding","count":3,"tags":["a"]}`,
		`{"kind":"finding","count":3.0,"tags":["a","b"],"note":null}`,
		`{"kind":"finding","count":10,"tags":["a"],"note":"äöü","meta":{"x":true}}`,
	}
	for _, v := range ok {
		if err := s.Validate([]byte(v)); err != nil {
			t.Errorf("%s: %v", v, err)
		}
	}
	bad := map[string]string{
		"missing required": `{"kind":"finding","count":3}`,
		"wrong const":      `{"kind":"other","count":3,"tags":["a"]}`,
		"fraction int":     `{"kind":"finding","count":1.5,"tags":["a"]}`,
		"over maximum":     `{"kind":"finding","count":11,"tags":["a"]}`,
		"below minimum":    `{"kind":"finding","count":-1,"tags":["a"]}`,
		"pattern":          `{"kind":"finding","count":1,"tags":["A"]}`,
		"too many items":   `{"kind":"finding","count":1,"tags":["a","b","c"]}`,
		"too few items":    `{"kind":"finding","count":1,"tags":[]}`,
		"too long":         `{"kind":"finding","count":1,"tags":["a"],"note":"abcd"}`,
		"too short":        `{"kind":"finding","count":1,"tags":["a"],"note":"a"}`,
		"extra property":   `{"kind":"finding","count":1,"tags":["a"],"x":1}`,
		"extra wrong type": `{"kind":"finding","count":1,"tags":["a"],"meta":{"x":"yes"}}`,
		"duplicate key":    `{"kind":"finding","count":1,"tags":["a"],"count":2}`,
		"trailing data":    `{"kind":"finding","count":1,"tags":["a"]} {}`,
		"not object":       `["finding"]`,
		"invalid json":     `{"kind":`,
		"huge exponent":    `{"kind":"finding","count":1e99999999,"tags":["a"]}`,
		"big exponent":     `{"kind":"finding","count":1e401,"tags":["a"]}`,
		"tiny exponent":    `{"kind":"finding","count":1E-401,"tags":["a"]}`,
		"long number":      `{"kind":"finding","count":1` + strings.Repeat("0", maxNumberLen) + `,"tags":["a"]}`,
	}
	for name, v := range bad {
		t.Run(name, func(t *testing.T) {
			if err := s.Validate([]byte(v)); !errors.Is(err, ErrSchemaMismatch) {
				t.Fatalf("err = %v, want ErrSchemaMismatch", err)
			}
		})
	}
}

func TestSchemaErrorsClipModelKeys(t *testing.T) {
	s, err := CompileSchema(json.RawMessage(`{"type":"object"}`))
	if err != nil {
		t.Fatal(err)
	}
	err = s.Validate([]byte(`{"` + strings.Repeat("k", 10_000) + `":1}`))
	if !errors.Is(err, ErrSchemaMismatch) || len(err.Error()) > 300 {
		t.Fatalf("err = %.100v (len %d)", err, len(err.Error()))
	}
}

func TestSchemaNumberBounds(t *testing.T) {
	if _, err := CompileSchema(json.RawMessage(`{"type":"number","maximum":1e999999}`)); !errors.Is(err, ErrInvalidSchema) {
		t.Fatalf("huge maximum: err = %v, want ErrInvalidSchema", err)
	}
	s, err := CompileSchema(json.RawMessage(`{"type":"array","items":{"type":"integer","minimum":-1e400,"maximum":1e400,"enum":[1e400,0]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate([]byte(`[1e400,0.0e-400,10e399]`)); err != nil {
		t.Fatalf("numbers at the bound: %v", err)
	}
}

// A number big.Rat cannot hold must fail the check, not panic on a nil Rat.
func TestSchemaCheckUnparsableNumber(t *testing.T) {
	s, err := CompileSchema(json.RawMessage(`{"type":"number","minimum":0}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.check(json.Number("1e99999999"), "$"); err == nil {
		t.Fatal("unparsable number passed")
	}
}

func TestSchemaRejectsHugeNumbersFast(t *testing.T) {
	s, err := CompileSchema(json.RawMessage(`{"type":"array","items":{"type":"integer","minimum":0}}`))
	if err != nil {
		t.Fatal(err)
	}
	answer := "[" + strings.TrimSuffix(strings.Repeat("1e999999,", DefaultMaxOutputBytes/9), ",") + "]"
	start := time.Now()
	if err := s.Validate([]byte(answer)); !errors.Is(err, ErrSchemaMismatch) {
		t.Fatalf("err = %v, want ErrSchemaMismatch", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("rejecting %d bytes of huge numbers took %s", len(answer), d)
	}
}

func TestStrictDefaultOnlyForObjectSchemas(t *testing.T) {
	s, err := CompileSchema(json.RawMessage(`{
		"type": "object",
		"properties": {
			"any": {},
			"described": {"description": "free-form"},
			"strings": {"type": ["string", "null"]},
			"closed": {"type": "object"},
			"shaped": {"properties": {"a": {"type": "string"}}}
		}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{
		`{"any":{"x":1,"y":[1]}}`,
		`{"any":3}`,
		`{"described":{"nested":{"deep":true}}}`,
		`{"closed":{}}`,
		`{"shaped":{"a":"b"}}`,
	} {
		if err := s.Validate([]byte(v)); err != nil {
			t.Errorf("%s: %v", v, err)
		}
	}
	for _, v := range []string{
		`{"extra":1}`,
		`{"closed":{"x":1}}`,
		`{"shaped":{"a":"b","c":1}}`,
	} {
		if err := s.Validate([]byte(v)); !errors.Is(err, ErrSchemaMismatch) {
			t.Errorf("%s: err = %v, want ErrSchemaMismatch", v, err)
		}
	}
}
