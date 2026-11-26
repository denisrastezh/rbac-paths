package paths

// Technique is one documented Kubernetes RBAC escalation technique. A
// target technique ends a path. A step technique moves from one principal
// to another, or to the ability to run pods in a namespace.
type Technique struct {
	ID       string
	Target   bool
	Title    string
	Requires string
	Why      string
	Source   string
}

// Technique IDs. Target IDs are also the values of --fail-on.
const (
	TClusterAdmin   = "cluster-admin"
	TSecrets        = "secrets"
	TPodsExec       = "pods-exec"
	TBind           = "bind"
	TEscalate       = "escalate"
	TImpersonate    = "impersonate"
	TNodesProxy     = "nodes-proxy"
	TRBACWrite      = "rbac-write"
	TWebhookWrite   = "webhook-write"
	SGroupMember    = "group-member"
	SWorkloadCreate = "workload-create"
	SMountToken     = "mount-token"
	SMountSecrets   = "mount-secrets"
	STokenRequest   = "token-request"
	SExecToken      = "exec-token"
)

const (
	docsRBAC          = "https://kubernetes.io/docs/reference/access-authn-authz/rbac/"
	docsGoodPractices = "https://kubernetes.io/docs/concepts/security/rbac-good-practices/"
	docsAuthz         = "https://kubernetes.io/docs/reference/access-authn-authz/authorization/"
	threatMatrix      = "https://microsoft.github.io/Threat-Matrix-for-Kubernetes/techniques/"
)

// Techniques is the full rule table, in the order the README lists it.
var Techniques = []Technique{
	{
		ID: TClusterAdmin, Target: true,
		Title:    "Cluster admin",
		Requires: "a ClusterRoleBinding to a role with a rule of verbs *, apiGroups * and resources *, with no resourceNames",
		Why:      "Every verb on every resource in every namespace, including resource types added later. This is the rule of the built-in cluster-admin ClusterRole.",
		Source:   docsRBAC + "#user-facing-roles",
	},
	{
		ID: TSecrets, Target: true,
		Title:    "Read Secrets",
		Requires: "get, list or watch on secrets",
		Why:      "get reads a Secret. list and watch return the contents of every Secret they cover.",
		Source:   docsGoodPractices + "#listing-secrets",
	},
	{
		ID: TPodsExec, Target: true,
		Title:    "Exec or attach into pods",
		Requires: "create on pods/exec or pods/attach",
		Why:      "Runs commands in, or attaches to, a running container, with access to everything the container can reach.",
		Source:   threatMatrix + "Exec%20into%20container/",
	},
	{
		ID: TBind, Target: true,
		Title:    "Bind any role",
		Requires: "bind on roles or clusterroles",
		Why:      "Creates bindings to roles with permissions the subject does not hold, which bypasses the API server's escalation check.",
		Source:   docsGoodPractices + "#bind-verb",
	},
	{
		ID: TEscalate, Target: true,
		Title:    "Escalate roles",
		Requires: "escalate on roles or clusterroles",
		Why:      "Creates or updates roles with permissions the subject does not hold.",
		Source:   docsGoodPractices + "#escalate-verb",
	},
	{
		ID: TImpersonate, Target: true,
		Title:    "Impersonate",
		Requires: "impersonate on users, groups or serviceaccounts",
		Why:      "Acts as another user, group or service account and gains its rights.",
		Source:   docsGoodPractices + "#impersonate-verb",
	},
	{
		ID: TNodesProxy, Target: true,
		Title:    "Kubelet API through nodes/proxy",
		Requires: "get or create on nodes/proxy",
		Why:      "Reaches the kubelet API, which runs commands in every pod on the node and bypasses audit logging and admission control. get alone is enough.",
		Source:   docsGoodPractices + "#access-to-proxy-subresource-of-nodes",
	},
	{
		ID: TRBACWrite, Target: true,
		Title:    "Write RBAC objects",
		Requires: "create, update or patch on roles, clusterroles, rolebindings or clusterrolebindings",
		Why:      "Changes who holds which permissions. The API server only lets the subject grant permissions it already holds, unless it also has bind or escalate.",
		Source:   docsRBAC + "#privilege-escalation-prevention-and-bootstrapping",
	},
	{
		ID: TWebhookWrite, Target: true,
		Title:    "Write admission webhooks",
		Requires: "create, update or patch on mutatingwebhookconfigurations or validatingwebhookconfigurations",
		Why:      "A webhook reads every object admitted to the cluster, and a mutating webhook can change it.",
		Source:   docsGoodPractices + "#control-admission-webhooks",
	},
	{
		ID:       SGroupMember,
		Title:    "Group membership",
		Requires: "a service account is in system:serviceaccounts, system:serviceaccounts:<namespace> and system:authenticated; a user is in system:authenticated",
		Why:      "A binding to a group grants its rules to every member.",
		Source:   docsRBAC + "#service-account-permissions",
	},
	{
		ID:       SWorkloadCreate,
		Title:    "Create workloads",
		Requires: "create on pods, deployments, replicasets, statefulsets, daemonsets, jobs, cronjobs or replicationcontrollers",
		Why:      "Whoever can create a workload in a namespace can run a pod there with any service account and any Secret of that namespace.",
		Source:   docsGoodPractices + "#workload-creation",
	},
	{
		ID:       SMountToken,
		Title:    "Mount a service account token",
		Requires: "the ability to run pods in the service account's namespace",
		Why:      "A pod can run as any service account in its namespace and so act with that account's rights.",
		Source:   docsAuthz + "#escalation-paths",
	},
	{
		ID:       SMountSecrets,
		Title:    "Mount Secrets",
		Requires: "the ability to run pods in the Secret's namespace",
		Why:      "A pod can mount any Secret of its namespace as a volume or an environment variable.",
		Source:   docsAuthz + "#escalation-paths",
	},
	{
		ID:       STokenRequest,
		Title:    "Request a service account token",
		Requires: "create on serviceaccounts/token",
		Why:      "Issues a token for an existing service account and so acts with its rights.",
		Source:   docsGoodPractices + "#token-request",
	},
	{
		ID:       SExecToken,
		Title:    "Read a running pod's token",
		Requires: "create on pods/exec for a running pod whose service account token is mounted",
		Why:      "Inside the container the token is a file, so exec reads it and acts with that service account's rights.",
		Source:   threatMatrix + "container%20service%20account/",
	},
}

// TechniqueByID returns the technique with the ID, or false.
func TechniqueByID(id string) (Technique, bool) {
	for _, t := range Techniques {
		if t.ID == id {
			return t, true
		}
	}
	return Technique{}, false
}

// TargetKinds lists the target technique IDs in table order.
func TargetKinds() []string {
	var out []string
	for _, t := range Techniques {
		if t.Target {
			out = append(out, t.ID)
		}
	}
	return out
}
