package k8s

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Limits bound the work and memory one load may use. Input is hostile: a dump
// can come from anyone.
type Limits struct {
	// MaxBytes is the largest input accepted, in bytes.
	MaxBytes int64
	// MaxObjects is the largest number of objects accepted, of any kind.
	MaxObjects int
}

// DefaultLimits fit a large real cluster and keep memory to a few hundred MB.
var DefaultLimits = Limits{MaxBytes: 256 << 20, MaxObjects: 500_000}

// maxWarnings caps the warnings kept, so hostile input cannot fill memory with them.
const maxWarnings = 100

// ErrTooLarge means the input passed Limits.MaxBytes.
var ErrTooLarge = errors.New("input is larger than the size limit")

// ErrTooManyObjects means the input passed Limits.MaxObjects.
var ErrTooManyObjects = errors.New("input has more objects than the object limit")

// item holds every field the loader reads from any kind. Unknown fields, such
// as Secret data or pod environment values, are discarded by the decoder.
type item struct {
	APIVersion      string           `json:"apiVersion"`
	Kind            string           `json:"kind"`
	Metadata        Meta             `json:"metadata"`
	Rules           []PolicyRule     `json:"rules"`
	AggregationRule *AggregationRule `json:"aggregationRule"`
	Subjects        []Subject        `json:"subjects"`
	RoleRef         RoleRef          `json:"roleRef"`
	// AutomountToken is a ServiceAccount's automountServiceAccountToken.
	AutomountToken *bool `json:"automountServiceAccountToken"`
	Spec           struct {
		ServiceAccountName           string `json:"serviceAccountName"`
		ServiceAccount               string `json:"serviceAccount"`
		AutomountServiceAccountToken *bool  `json:"automountServiceAccountToken"`
	} `json:"spec"`
	Status struct {
		Phase string `json:"phase"`
	} `json:"status"`

	// counted is set once the item has counted toward Limits.MaxObjects.
	counted bool
}

// countingReader fails once more than limit bytes have been read.
type countingReader struct {
	r     io.Reader
	limit int64
	n     int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	if c.n > c.limit {
		return 0, ErrTooLarge
	}
	if int64(len(p)) > c.limit-c.n+1 {
		p = p[:c.limit-c.n+1]
	}
	n, err := c.r.Read(p)
	c.n += int64(n)
	if c.n > c.limit {
		return n, ErrTooLarge
	}
	return n, err
}

// Loader collects objects from one or more inputs into a Cluster.
type Loader struct {
	limits  Limits
	cluster Cluster
	dropped int
	bytes   int64
}

// NewLoader returns a Loader with the given limits. Zero fields take the defaults.
func NewLoader(l Limits) *Loader {
	if l.MaxBytes <= 0 {
		l.MaxBytes = DefaultLimits.MaxBytes
	}
	if l.MaxObjects <= 0 {
		l.MaxObjects = DefaultLimits.MaxObjects
	}
	return &Loader{limits: l}
}

// Load reads one dump with the given limits.
func Load(r io.Reader, l Limits) (*Cluster, error) {
	ld := NewLoader(l)
	if err := ld.Read(r); err != nil {
		return nil, err
	}
	return ld.Cluster(), nil
}

// Cluster returns what was loaded so far.
func (ld *Loader) Cluster() *Cluster {
	c := ld.cluster
	if ld.dropped > 0 {
		c.Warnings = append(append([]string(nil), c.Warnings...), fmt.Sprintf("%d more warnings not shown", ld.dropped))
	}
	return &c
}

func (ld *Loader) warn(format string, args ...any) {
	if len(ld.cluster.Warnings) >= maxWarnings {
		ld.dropped++
		return
	}
	ld.cluster.Warnings = append(ld.cluster.Warnings, fmt.Sprintf(format, args...))
}

// Read decodes a stream of JSON values: a List such as kubectl prints, a
// typed list from the API, a single object, or a JSON array of objects.
// The byte limit counts across every call on the same Loader.
func (ld *Loader) Read(r io.Reader) error {
	cr := &countingReader{r: r, limit: ld.limits.MaxBytes - ld.bytes}
	defer func() { ld.bytes += cr.n }()
	dec := json.NewDecoder(cr)
	values := 0
	for {
		err := ld.readValue(dec, "")
		if errors.Is(err, io.EOF) && values > 0 {
			return nil
		}
		if err != nil {
			return wrap(err, cr)
		}
		values++
	}
}

// ReadList decodes one typed list whose items carry no kind, as the API
// returns them, and gives each item the kind given.
func (ld *Loader) ReadList(r io.Reader, kind string) (next string, err error) {
	cr := &countingReader{r: r, limit: ld.limits.MaxBytes - ld.bytes}
	defer func() { ld.bytes += cr.n }()
	dec := json.NewDecoder(cr)
	var meta struct {
		Continue string `json:"continue"`
	}
	if err := ld.readObject(dec, kind, &meta); err != nil {
		return "", wrap(err, cr)
	}
	return meta.Continue, nil
}

func wrap(err error, cr *countingReader) error {
	if errors.Is(err, ErrTooLarge) || errors.Is(err, ErrTooManyObjects) {
		return err
	}
	if cr.n > cr.limit {
		return ErrTooLarge
	}
	if errors.Is(err, io.EOF) {
		return errors.New("no JSON input")
	}
	var syn *json.SyntaxError
	if errors.As(err, &syn) {
		return fmt.Errorf("input is not valid JSON at byte %d: %s", syn.Offset, syn.Error())
	}
	return fmt.Errorf("input is not a Kubernetes JSON dump: %w", err)
}

// readValue reads one top-level value. defaultKind is the kind of items that
// carry none.
func (ld *Loader) readValue(dec *json.Decoder, defaultKind string) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch tok {
	case json.Delim('{'):
		return ld.readObjectBody(dec, defaultKind, nil)
	case json.Delim('['):
		return ld.readItemsBody(dec, defaultKind, nil)
	default:
		return fmt.Errorf("expected an object or an array, found %v", tok)
	}
}

func (ld *Loader) readObject(dec *json.Decoder, defaultKind string, meta any) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok != json.Delim('{') {
		return fmt.Errorf("expected an object, found %v", tok)
	}
	return ld.readObjectBody(dec, defaultKind, meta)
}

// readObjectBody reads the keys of an object after its opening brace. The
// items array of a list is streamed one item at a time, so a large list never
// sits in memory as raw JSON. Every other key is kept raw until the end,
// because kubectl prints "kind" after "items".
func (ld *Loader) readObjectBody(dec *json.Decoder, defaultKind string, listMeta any) error {
	fields := map[string]json.RawMessage{}
	var pending []item
	isList := false
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := tok.(string)
		if !ok {
			return fmt.Errorf("expected an object key, found %v", tok)
		}
		if key == "items" {
			isList = true
			if err := ld.readItems(dec, "", &pending); err != nil {
				return err
			}
			continue
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return err
		}
		fields[key] = raw
	}
	if _, err := dec.Token(); err != nil {
		return err
	}
	var kind string
	if raw, ok := fields["kind"]; ok {
		if err := json.Unmarshal(raw, &kind); err != nil {
			return fmt.Errorf("kind is not a string: %w", err)
		}
	}
	if isList || strings.HasSuffix(kind, "List") {
		itemKind := defaultKind
		if kind != "List" && strings.HasSuffix(kind, "List") {
			itemKind = strings.TrimSuffix(kind, "List")
		}
		for i := range pending {
			pending[i].Kind = itemKind
			if err := ld.add(&pending[i]); err != nil {
				return err
			}
		}
		if listMeta != nil {
			if raw, ok := fields["metadata"]; ok {
				if err := json.Unmarshal(raw, listMeta); err != nil {
					return fmt.Errorf("list metadata: %w", err)
				}
			}
		}
		return nil
	}
	whole, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	var it item
	if err := json.Unmarshal(whole, &it); err != nil {
		return err
	}
	if it.Kind == "" {
		it.Kind = defaultKind
	}
	return ld.add(&it)
}

// readItems streams an array of objects. Items without a kind go to pending,
// or take defaultKind when pending is nil.
func (ld *Loader) readItems(dec *json.Decoder, defaultKind string, pending *[]item) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		return nil
	}
	if tok != json.Delim('[') {
		return fmt.Errorf("items is not an array")
	}
	return ld.readItemsBody(dec, defaultKind, pending)
}

// readItemsBody reads array elements after the opening bracket.
func (ld *Loader) readItemsBody(dec *json.Decoder, defaultKind string, pending *[]item) error {
	for dec.More() {
		var it item
		if err := dec.Decode(&it); err != nil {
			return err
		}
		switch {
		case it.Kind != "":
			if err := ld.add(&it); err != nil {
				return err
			}
		case pending != nil:
			if err := ld.count(); err != nil {
				return err
			}
			it.counted = true
			*pending = append(*pending, it)
		default:
			it.Kind = defaultKind
			if err := ld.add(&it); err != nil {
				return err
			}
		}
	}
	_, err := dec.Token()
	return err
}

func (ld *Loader) count() error {
	ld.cluster.Objects++
	if ld.cluster.Objects > ld.limits.MaxObjects {
		return ErrTooManyObjects
	}
	return nil
}

// apiVersionOK refuses an object of a known kind from another API group, such
// as a custom resource that is also called Role. A missing apiVersion is
// accepted, because typed API lists omit it on items.
func apiVersionOK(kind, apiVersion string) bool {
	if apiVersion == "" {
		return true
	}
	switch kind {
	case KindServiceAccount, KindPod:
		return apiVersion == "v1"
	default:
		return strings.HasPrefix(apiVersion, "rbac.authorization.k8s.io/")
	}
}

func (ld *Loader) add(it *item) error {
	// Items that went through pending were counted already.
	if !it.counted {
		if err := ld.count(); err != nil {
			return err
		}
	}
	m := it.Metadata
	switch it.Kind {
	case KindServiceAccount, KindRole, KindClusterRole, KindRoleBinding, KindClusterRoleBinding, KindPod:
	default:
		return nil
	}
	if !apiVersionOK(it.Kind, it.APIVersion) {
		ld.warn("skipped %s %s: apiVersion %s is not the Kubernetes one", it.Kind, ref(m), it.APIVersion)
		return nil
	}
	if m.Name == "" {
		ld.warn("skipped a %s with no name", it.Kind)
		return nil
	}
	namespaced := it.Kind != KindClusterRole && it.Kind != KindClusterRoleBinding
	if namespaced && m.Namespace == "" {
		ld.warn("skipped %s %s: no namespace", it.Kind, m.Name)
		return nil
	}
	if !namespaced {
		m.Namespace = ""
	}
	switch it.Kind {
	case KindServiceAccount:
		ld.cluster.ServiceAccounts = append(ld.cluster.ServiceAccounts, ServiceAccount{Meta: m, AutomountToken: it.AutomountToken})
	case KindRole, KindClusterRole:
		r := Role{Kind: it.Kind, Meta: m, Rules: it.Rules}
		if it.Kind == KindClusterRole {
			r.Aggregation = it.AggregationRule
		}
		ld.cluster.Roles = append(ld.cluster.Roles, r)
	case KindRoleBinding, KindClusterRoleBinding:
		ld.cluster.Bindings = append(ld.cluster.Bindings, Binding{Kind: it.Kind, Meta: m, Subjects: it.Subjects, RoleRef: it.RoleRef})
	case KindPod:
		sa := it.Spec.ServiceAccountName
		if sa == "" {
			sa = it.Spec.ServiceAccount
		}
		if sa == "" {
			sa = "default"
		}
		ld.cluster.Pods = append(ld.cluster.Pods, Pod{Meta: m, ServiceAccountName: sa, AutomountToken: it.Spec.AutomountServiceAccountToken, Phase: it.Status.Phase})
	}
	return nil
}

func ref(m Meta) string {
	if m.Namespace == "" {
		return m.Name
	}
	return m.Namespace + "/" + m.Name
}
