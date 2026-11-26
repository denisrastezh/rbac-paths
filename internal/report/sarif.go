package report

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strings"

	"github.com/denisrastezh/rbac-paths/internal/paths"
)

// SARIF 2.1.0 types, only the parts this tool writes
// (https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html).

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations"`
	Results     []sarifResult     `json:"results"`
}

type sarifInvocation struct {
	ExecutionSuccessful        bool                `json:"executionSuccessful"`
	ToolExecutionNotifications []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Level      string       `json:"level"`
	Message    sarifText    `json:"message"`
	Descriptor sarifDescRef `json:"descriptor"`
}

type sarifDescRef struct {
	ID string `json:"id"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name    string      `json:"name"`
	Version string      `json:"version"`
	Rules   []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	ShortDescription     sarifText      `json:"shortDescription"`
	FullDescription      sarifText      `json:"fullDescription"`
	HelpURI              string         `json:"helpUri"`
	Help                 sarifText      `json:"help"`
	DefaultConfiguration sarifConfig    `json:"defaultConfiguration"`
	Properties           map[string]any `json:"properties"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysical `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogical `json:"logicalLocations"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifLogical struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind"`
}

// SARIF levels have no ranking here: every target is a documented
// escalation, so every result is an error.
const sarifLevel = "error"

func ruleName(id string) string {
	var b strings.Builder
	for _, part := range strings.Split(id, "-") {
		if part == "" {
			continue
		}
		b.WriteString(strings.ToUpper(part[:1]) + part[1:])
	}
	return b.String()
}

// fileURI turns a file path into a relative URI reference.
func fileURI(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	var b strings.Builder
	for _, c := range []byte(p) {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', strings.IndexByte("-._~/", c) >= 0:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// SARIF writes the report as a SARIF 2.1.0 log.
func SARIF(w io.Writer, r *Report) error {
	var rules []sarifRule
	index := map[string]int{}
	for _, t := range paths.Techniques {
		if !t.Target {
			continue
		}
		index[t.ID] = len(rules)
		rules = append(rules, sarifRule{
			ID:                   t.ID,
			Name:                 ruleName(t.ID),
			ShortDescription:     sarifText{t.Title},
			FullDescription:      sarifText{t.Why},
			HelpURI:              t.Source,
			Help:                 sarifText{"Needs " + t.Requires + ". Source: " + t.Source},
			DefaultConfiguration: sarifConfig{sarifLevel},
			Properties:           map[string]any{"tags": []string{"security", "kubernetes", "rbac"}},
		})
	}
	results := []sarifResult{}
	for _, f := range r.Findings {
		chains := make([]string, len(f.Paths))
		for i, p := range f.Paths {
			chains[i] = Clean(Chain(f.Subject.ID, p))
		}
		sum := sha256.Sum256([]byte(f.Subject.ID + "\x00" + f.Target.Key()))
		loc := sarifLocation{LogicalLocations: []sarifLogical{{Name: Clean(f.Subject.Name), FullyQualifiedName: Clean(f.Subject.ID), Kind: "object"}}}
		if r.Input != "" {
			loc.PhysicalLocation = &sarifPhysical{ArtifactLocation: sarifArtifact{URI: fileURI(r.Input)}}
		}
		msg := fmt.Sprintf("%s can reach %s in %s: %s", f.Subject.ID, f.Text, plural(f.Length, "step", "steps"), chains[0])
		results = append(results, sarifResult{
			RuleID:              f.Target.Kind,
			RuleIndex:           index[f.Target.Kind],
			Level:               sarifLevel,
			Message:             sarifText{Clean(msg)},
			Locations:           []sarifLocation{loc},
			PartialFingerprints: map[string]string{"rbacPath/v1": hex.EncodeToString(sum[:])},
			Properties:          map[string]any{"subject": f.Subject.ID, "target": f.Target, "length": f.Length, "paths": chains, "morePaths": f.MorePaths},
		})
	}
	// A truncated search did not check every subject, so the run is marked
	// unsuccessful: a partial result must not read as a complete one.
	inv := sarifInvocation{ExecutionSuccessful: !r.Summary.Truncated}
	if r.Summary.Truncated {
		inv.ToolExecutionNotifications = append(inv.ToolExecutionNotifications, sarifNotification{
			Level: "error",
			Message: sarifText{fmt.Sprintf("The search stopped at --max-findings %d, so not every subject was searched and the results are incomplete.",
				r.Summary.MaxFindings)},
			Descriptor: sarifDescRef{ID: "max-findings"},
		})
	}
	if len(r.Summary.Groups) > 0 {
		inv.ToolExecutionNotifications = append(inv.ToolExecutionNotifications, sarifNotification{
			Level:      "note",
			Message:    sarifText{Clean("Also searched the groups the --subject subjects are in: " + strings.Join(r.Summary.Groups, ", "))},
			Descriptor: sarifDescRef{ID: "member-groups"},
		})
	}
	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{Tool: sarifTool{Driver: sarifDriver{Name: r.Tool, Version: r.Version, Rules: rules}},
			Invocations: []sarifInvocation{inv}, Results: results}},
	}
	return writeJSON(w, log)
}
