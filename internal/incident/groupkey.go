package incident

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Group key sources: which rule chose the labels an alert is grouped by.
const (
	GroupSourceDefault    = "default"
	GroupSourceConfig     = "config"
	GroupSourceAnnotation = "annotation"
)

// GroupByAnnotation is the rule annotation listing the labels to group by; GroupOptOut there disables grouping.
const (
	GroupByAnnotation = "sre_group_by"
	GroupOptOut       = "none"
)

const alertnameLabel = "alertname"

// groupKeyVersion is hashed first so a change to the encoding never matches keys made by an older one.
const groupKeyVersion = "autosre-group-v1"

// DefaultGroupIgnoreLabels are the per-target labels that keep otherwise identical alerts apart.
var DefaultGroupIgnoreLabels = []string{"instance", "host", "hostname", "node", "pod", "container", "endpoint"}

var labelNameRE = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

// ValidLabelName reports whether s is a Prometheus label name.
func ValidLabelName(s string) bool { return labelNameRE.MatchString(s) }

// GroupRule overrides grouping for one alertname; exactly one field is set.
type GroupRule struct {
	By       []string `yaml:"by,omitempty" json:"by,omitempty"`
	Ignore   []string `yaml:"ignore,omitempty" json:"ignore,omitempty"`
	Disabled bool     `yaml:"disabled,omitempty" json:"disabled,omitempty"`
}

// Validate reports a rule that sets other than exactly one of by, ignore and disabled, or names an invalid label.
func (r GroupRule) Validate() error {
	set := 0
	for _, b := range []bool{len(r.By) > 0, len(r.Ignore) > 0, r.Disabled} {
		if b {
			set++
		}
	}
	if set != 1 {
		return errors.New("set exactly one of by, ignore and disabled")
	}
	for _, l := range r.By {
		if !ValidLabelName(l) {
			return fmt.Errorf("by: invalid label name %q", l)
		}
	}
	for _, l := range r.Ignore {
		if !ValidLabelName(l) || l == alertnameLabel {
			return fmt.Errorf("ignore: invalid label name %q", l)
		}
	}
	return nil
}

// GroupConfig holds what group key derivation needs from the configuration.
type GroupConfig struct {
	IgnoreLabels []string
	Rules        map[string]GroupRule
}

// GroupKey says how an alert groups.
type GroupKey struct {
	// Key is the hex sha256 shared by every alert of the group; empty when the alert is not grouped.
	Key string
	// By are the sorted label names, besides alertname, that the key covers.
	By     []string
	Source string
	// AnnotationErr reports an invalid sre_group_by annotation, which was ignored for the default.
	AnnotationErr error
}

// DeriveGroupKey picks a config rule, else the sre_group_by annotation, else all labels but IgnoreLabels; ok is false if ungrouped.
func DeriveGroupKey(labels, annotations map[string]string, cfg GroupConfig) (GroupKey, bool) {
	name := labels[alertnameLabel]
	if name == "" {
		return GroupKey{}, false
	}
	var g GroupKey
	if rule, found := cfg.Rules[name]; found {
		g.Source = GroupSourceConfig
		switch {
		case rule.Disabled:
			return g, false
		case len(rule.By) > 0:
			g.By = normalizeBy(rule.By)
		default:
			g.By = labelsExcept(labels, cfg.IgnoreLabels, rule.Ignore)
		}
		g.Key = groupHash(name, g.By, labels)
		return g, true
	}
	if raw, found := annotations[GroupByAnnotation]; found {
		by, optOut, err := parseGroupBy(raw)
		switch {
		case err != nil:
			g.AnnotationErr = err
		case optOut:
			g.Source = GroupSourceAnnotation
			return g, false
		default:
			g.Source = GroupSourceAnnotation
			g.By = by
			g.Key = groupHash(name, g.By, labels)
			return g, true
		}
	}
	g.Source = GroupSourceDefault
	g.By = labelsExcept(labels, cfg.IgnoreLabels, nil)
	g.Key = groupHash(name, g.By, labels)
	return g, true
}

// parseGroupBy reads a comma-separated label list, tolerating spaces; a lone "none" opts out.
func parseGroupBy(raw string) (by []string, optOut bool, err error) {
	for _, s := range strings.Split(raw, ",") {
		if s = strings.TrimSpace(s); s != "" {
			by = append(by, s)
		}
	}
	if len(by) == 1 && strings.EqualFold(by[0], GroupOptOut) {
		return nil, true, nil
	}
	if len(by) == 0 {
		return nil, false, fmt.Errorf("%s annotation lists no labels", GroupByAnnotation)
	}
	for _, l := range by {
		if !ValidLabelName(l) {
			return nil, false, fmt.Errorf("%s annotation: invalid label name %q", GroupByAnnotation, l)
		}
	}
	return normalizeBy(by), false, nil
}

func normalizeBy(by []string) []string {
	out := slices.DeleteFunc(slices.Clone(by), func(l string) bool { return l == alertnameLabel })
	slices.Sort(out)
	return slices.Compact(out)
}

func labelsExcept(labels map[string]string, ignore, extra []string) []string {
	out := make([]string, 0, len(labels))
	for l, v := range labels {
		if v != "" && l != alertnameLabel && !slices.Contains(ignore, l) && !slices.Contains(extra, l) {
			out = append(out, l)
		}
	}
	slices.Sort(out)
	return out
}

// groupHash length-prefixes every field so no two label sets encode alike; a missing label hashes as empty, as in Prometheus.
func groupHash(alertname string, by []string, labels map[string]string) string {
	var b []byte
	field := func(s string) {
		b = binary.AppendUvarint(b, uint64(len(s)))
		b = append(b, s...)
	}
	field(groupKeyVersion)
	field(alertname)
	b = binary.AppendUvarint(b, uint64(len(by)))
	for _, l := range by {
		field(l)
		field(labels[l])
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
