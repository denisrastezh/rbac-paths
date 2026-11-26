// Package report prints search results as text, JSON or SARIF 2.1.0.
//
// Every name in the output comes from hostile input. Text and SARIF
// messages escape control, format and bidirectional characters, so a name
// cannot rewrite the terminal or hide part of a line. JSON and SARIF output
// carry the same characters as \uXXXX escapes, so the values stay exact.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/denisrastezh/rbac-paths/internal/paths"
)

// Report is everything one run prints.
type Report struct {
	Tool     string          `json:"tool"`
	Version  string          `json:"version"`
	Schema   int             `json:"schemaVersion"`
	Query    string          `json:"query,omitempty"`
	Summary  Summary         `json:"summary"`
	Findings []paths.Finding `json:"findings"`
	Warnings []string        `json:"warnings"`
	// Input is the input file for SARIF locations, or empty for a live read.
	Input string `json:"-"`
}

// Summary counts what a run found.
type Summary struct {
	Objects   int  `json:"objects"`
	Subjects  int  `json:"subjects"`
	Findings  int  `json:"findings"`
	Truncated bool `json:"truncated"`
	// MaxFindings is the limit that stopped the search, when Truncated.
	MaxFindings int `json:"maxFindings,omitempty"`
	// Groups lists the groups searched because a --subject is a member.
	Groups []string `json:"memberGroups,omitempty"`
}

// plural returns "1 finding" or "2 findings".
func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

// Clean escapes every rune that is not a printable graphic character, and
// every bidirectional control, as \uXXXX.
func Clean(s string) string {
	ok := true
	for _, r := range s {
		if !safeRune(r) {
			ok = false
			break
		}
	}
	if ok {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if safeRune(r) {
			b.WriteRune(r)
		} else {
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	return b.String()
}

func safeRune(r rune) bool {
	if r == '\\' {
		// Escape the escape character too, so A in a name cannot pass
		// for an escaped rune.
		return false
	}
	if r == unicode.ReplacementChar || !unicode.IsGraphic(r) || unicode.Is(unicode.Cf, r) {
		return false
	}
	return !unicode.Is(unicode.Bidi_Control, r)
}

// Chain renders a path on one line, as the README shows it.
func Chain(subject string, steps []paths.Step) string {
	parts := []string{subject}
	for _, s := range steps {
		if s.Rule != nil {
			parts = append(parts, s.Rule.Binding.String(), s.Rule.Role.String())
		}
		parts = append(parts, s.Text)
	}
	return strings.Join(parts, " → ")
}

func ruleText(r *paths.StepRule) string {
	q := func(xs []string) string {
		out := make([]string, len(xs))
		for i, x := range xs {
			if x == "" {
				x = `""`
			}
			out[i] = x
		}
		return strings.Join(out, ", ")
	}
	s := fmt.Sprintf("%s → %s, rule %d", r.Binding, r.Role, r.Index)
	if r.From != r.Role {
		s += fmt.Sprintf(" (aggregated from %s)", r.From)
	}
	s += fmt.Sprintf(" (verbs: %s; apiGroups: %s; resources: %s", q(r.Verbs), q(r.Groups), q(r.Res))
	if len(r.Names) > 0 {
		s += "; resourceNames: " + q(r.Names)
	}
	return s + ")"
}

func subjectLine(s paths.Subject) string {
	if s.Members == nil {
		return s.ID
	}
	m := s.Members.Note
	if len(s.Members.IDs) > 0 {
		m += ": " + strings.Join(s.Members.IDs, ", ")
		if s.Members.More > 0 {
			m += fmt.Sprintf(" and %d more", s.Members.More)
		}
	}
	return s.ID + " (" + m + ")"
}

// Text writes the human report.
func Text(w io.Writer, r *Report) error {
	ew := &errWriter{w: w}
	line := func(format string, args ...any) {
		ew.write(Clean(fmt.Sprintf(format, args...)) + "\n")
	}
	if r.Query != "" {
		line("%s %s: who can reach %s", r.Tool, r.Version, r.Query)
	} else {
		line("%s %s", r.Tool, r.Version)
	}
	switch {
	case len(r.Findings) == 0 && r.Query != "":
		line("No subject can reach %s. Read %s.", r.Query, plural(r.Summary.Objects, "object", "objects"))
	case len(r.Findings) == 0:
		line("No escalation paths found. Read %s.", plural(r.Summary.Objects, "object", "objects"))
	default:
		line("%s for %s. Read %s.", plural(r.Summary.Findings, "finding", "findings"),
			plural(r.Summary.Subjects, "subject", "subjects"), plural(r.Summary.Objects, "object", "objects"))
	}
	if len(r.Summary.Groups) > 0 {
		line("Also searched the groups these subjects are in, whose paths are shown under the group: %s.", strings.Join(r.Summary.Groups, ", "))
	}
	for _, f := range r.Findings {
		ew.write("\n")
		line("%s reaches %s in %s [%s]", subjectLine(f.Subject), f.Text, plural(f.Length, "step", "steps"), f.Target.Kind)
		for i, p := range f.Paths {
			if len(f.Paths) > 1 {
				line("  path %d: %s", i+1, Chain(f.Subject.ID, p))
			} else {
				line("  %s", Chain(f.Subject.ID, p))
			}
			for j, s := range p {
				if s.Rule != nil {
					line("    %d. [%s] %s: %s", j+1, s.Technique, s.Text, ruleText(s.Rule))
				} else {
					line("    %d. [%s] %s", j+1, s.Technique, s.Text)
				}
			}
		}
		if f.MorePaths {
			line("  More paths of the same length exist; %d shown.", len(f.Paths))
		}
	}
	if r.Summary.Truncated {
		ew.write("\n")
		line("Output stopped at %s by --max-findings. Not every subject was searched. Use --subject or a higher --max-findings to see the rest.", plural(r.Summary.MaxFindings, "finding", "findings"))
	}
	if len(r.Warnings) > 0 {
		ew.write("\n")
		line("Warnings:")
		for _, w := range r.Warnings {
			line("  - %s", w)
		}
	}
	return ew.err
}

// JSON writes the machine-readable report.
func JSON(w io.Writer, r *Report) error {
	if r.Findings == nil {
		r.Findings = []paths.Finding{}
	}
	if r.Warnings == nil {
		r.Warnings = []string{}
	}
	return writeJSON(w, r)
}

// writeJSON encodes v with two-space indents and escapes, as \uXXXX, every
// rune that Clean would escape. encoding/json leaves format and
// bidirectional characters raw. The result is the same JSON value.
func writeJSON(w io.Writer, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	var out strings.Builder
	out.Grow(len(b) + 1)
	for _, r := range string(b) {
		// Printable ASCII is safe; DEL (0x7f) is not, and encoding/json leaves it raw.
		if r == '\n' || (r >= ' ' && r < 0x7f) || (r >= utf8.RuneSelf && safeRune(r)) {
			out.WriteRune(r)
			continue
		}
		if r1, r2 := utf16.EncodeRune(r); r1 != unicode.ReplacementChar {
			fmt.Fprintf(&out, `\u%04x\u%04x`, r1, r2)
			continue
		}
		fmt.Fprintf(&out, `\u%04x`, r)
	}
	out.WriteByte('\n')
	_, err = io.WriteString(w, out.String())
	return err
}

type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) write(s string) {
	if e.err == nil {
		_, e.err = io.WriteString(e.w, s)
	}
}
