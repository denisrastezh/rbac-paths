// Package k8s holds the small subset of Kubernetes objects that rbac-paths reads,
// and the loader that decodes them from a kubectl JSON dump.
//
// Only the fields the analysis needs are decoded. Secret data, pod environment
// values, annotations and every other field are never decoded, so they cannot
// reach any output.
package k8s

// Kinds the loader keeps. Every other kind is skipped.
const (
	KindServiceAccount     = "ServiceAccount"
	KindRole               = "Role"
	KindClusterRole        = "ClusterRole"
	KindRoleBinding        = "RoleBinding"
	KindClusterRoleBinding = "ClusterRoleBinding"
	KindPod                = "Pod"
)

// Subject kinds in a binding.
const (
	SubjectServiceAccount = "ServiceAccount"
	SubjectUser           = "User"
	SubjectGroup          = "Group"
)

// Meta is the part of ObjectMeta the analysis uses.
type Meta struct {
	Name      string            `json:"name"`
	Namespace string            `json:"namespace"`
	Labels    map[string]string `json:"labels"`
}

// PolicyRule mirrors rbac.authorization.k8s.io/v1 PolicyRule.
type PolicyRule struct {
	Verbs           []string `json:"verbs"`
	APIGroups       []string `json:"apiGroups"`
	Resources       []string `json:"resources"`
	ResourceNames   []string `json:"resourceNames"`
	NonResourceURLs []string `json:"nonResourceURLs"`
}

// LabelSelectorRequirement mirrors metav1.LabelSelectorRequirement.
type LabelSelectorRequirement struct {
	Key      string   `json:"key"`
	Operator string   `json:"operator"`
	Values   []string `json:"values"`
}

// LabelSelector mirrors metav1.LabelSelector.
type LabelSelector struct {
	MatchLabels      map[string]string          `json:"matchLabels"`
	MatchExpressions []LabelSelectorRequirement `json:"matchExpressions"`
}

// AggregationRule mirrors rbac.authorization.k8s.io/v1 AggregationRule.
type AggregationRule struct {
	ClusterRoleSelectors []LabelSelector `json:"clusterRoleSelectors"`
}

// Role is a Role or a ClusterRole. Namespace is empty for a ClusterRole.
type Role struct {
	Kind        string
	Meta        Meta
	Rules       []PolicyRule
	Aggregation *AggregationRule
}

// Subject mirrors rbac.authorization.k8s.io/v1 Subject.
type Subject struct {
	Kind      string `json:"kind"`
	APIGroup  string `json:"apiGroup"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
}

// RoleRef mirrors rbac.authorization.k8s.io/v1 RoleRef.
type RoleRef struct {
	APIGroup string `json:"apiGroup"`
	Kind     string `json:"kind"`
	Name     string `json:"name"`
}

// Binding is a RoleBinding or a ClusterRoleBinding. Namespace is empty for a
// ClusterRoleBinding.
type Binding struct {
	Kind     string
	Meta     Meta
	Subjects []Subject
	RoleRef  RoleRef
}

// ServiceAccount is the part of a ServiceAccount the analysis uses.
type ServiceAccount struct {
	Meta Meta
	// AutomountToken is the account's automountServiceAccountToken. A pod's
	// own setting wins over it.
	AutomountToken *bool
}

// Pod is the part of a Pod the analysis uses: which service account it runs
// as, whether that token is mounted, and whether it is still running.
type Pod struct {
	Meta               Meta
	ServiceAccountName string
	AutomountToken     *bool
	Phase              string
}

// Cluster is everything loaded from one dump or one live read.
type Cluster struct {
	ServiceAccounts []ServiceAccount
	Roles           []Role
	Bindings        []Binding
	Pods            []Pod
	// Objects counts every object read, including skipped kinds.
	Objects int
	// Warnings describe objects that were skipped or could not be used.
	Warnings []string
}
