# rbac-paths

`rbac-paths` finds privilege-escalation paths in Kubernetes RBAC. For every service account, user and group it prints the shortest chain of documented steps that reaches cluster-admin, Secrets, `pods/exec`, `bind`, `escalate`, `impersonate`, `nodes/proxy`, RBAC writes or admission webhook writes. Each step names the binding, the role and the rule that allows it.

It reads a saved `kubectl` dump, or the cluster of your current kubeconfig with `get` and `list` only. It never writes to the cluster, never prints a Secret value and sends nothing anywhere: no telemetry, no update checks, no network beyond the Kubernetes API in live mode.

Built by the team behind [Warded](https://warded.eu), a read-only security platform built in Europe.

## Install

```sh
go install github.com/denisrastezh/rbac-paths@latest
```

Go 1.24 or later. Or build from a checkout with `go build .`.

## Use

Save a dump and scan it:

```sh
kubectl get serviceaccounts,roles,clusterroles,rolebindings,clusterrolebindings,pods -A -o json > cluster.json
rbac-paths scan -f cluster.json
```

Or read the current cluster directly. This needs `get` and `list` on roles, clusterroles, rolebindings and clusterrolebindings. Service accounts and pods are optional and only add detail:

```sh
rbac-paths scan --live
rbac-paths scan --live --context staging --kubeconfig ~/.kube/other
```

Example on the fixture `testdata/clusters/01-ci-runner-to-cluster-admin.json`, where a CI service account may create pods in `prod`:

```text
$ rbac-paths scan -f testdata/clusters/01-ci-runner-to-cluster-admin.json
rbac-paths 0.1.0
3 findings for 2 subjects. Read 6 objects.

sa/build/ci-runner reaches cluster-admin in 3 steps [cluster-admin]
  sa/build/ci-runner → RoleBinding prod/deployer → ClusterRole edit → create pods in namespace prod → mount the token of sa/prod/prod-admin → ClusterRoleBinding prod-admin → ClusterRole cluster-admin → cluster-admin
    1. [workload-create] create pods in namespace prod: RoleBinding prod/deployer → ClusterRole edit, rule 1 (verbs: get, list, create, delete; apiGroups: ""; resources: pods, services)
    2. [mount-token] mount the token of sa/prod/prod-admin
    3. [cluster-admin] cluster-admin: ClusterRoleBinding prod-admin → ClusterRole cluster-admin, rule 1 (verbs: *; apiGroups: *; resources: *)

sa/build/ci-runner reaches read Secrets in namespace prod in 2 steps [secrets]
  sa/build/ci-runner → RoleBinding prod/deployer → ClusterRole edit → create pods in namespace prod → mount any Secret of namespace prod
    1. [workload-create] create pods in namespace prod: RoleBinding prod/deployer → ClusterRole edit, rule 1 (verbs: get, list, create, delete; apiGroups: ""; resources: pods, services)
    2. [mount-secrets] mount any Secret of namespace prod

sa/prod/prod-admin reaches cluster-admin in 1 step [cluster-admin]
  sa/prod/prod-admin → ClusterRoleBinding prod-admin → ClusterRole cluster-admin → cluster-admin
    1. [cluster-admin] cluster-admin: ClusterRoleBinding prod-admin → ClusterRole cluster-admin, rule 1 (verbs: *; apiGroups: *; resources: *)
```

Ask who can read one Secret:

```text
$ rbac-paths who-can-reach secret/payments/db-credentials -f testdata/clusters/02-secrets-readers.json
rbac-paths 0.1.0: who can reach secret/payments/db-credentials
4 findings for 4 subjects. Read 10 objects.

sa/ops/backup-agent reaches read Secrets in every namespace in 1 step [secrets]
  sa/ops/backup-agent → ClusterRoleBinding backup-agent → ClusterRole secret-backup → read Secrets in every namespace
...
```

The full expected output of every fixture is in `testdata/golden/`.

### Output and CI

| Flag | Effect |
|---|---|
| `--json` | JSON, with every step's binding, role and rule |
| `--sarif` | SARIF 2.1.0 for code scanning tools. Every result is level `error` |
| `--fail-on cluster-admin,secrets` | Exit 1 if a path reaches one of these targets. `any` matches every target |
| `--subject sa/build/ci-runner` | Only paths from this subject and from the groups it is in, which are listed in the output. `user/system:serviceaccount:<ns>:<name>` is the same as `sa/<ns>/<name>`. Repeatable |
| `--max-paths 3` | Equally short paths shown per finding |
| `--max-findings`, `--max-input-mb`, `--max-objects`, `--timeout` | Limits for very large or hostile input |

Exit codes: `0` no matching path, `1` a `--fail-on` target was reached, `2` an error. A cluster-admin path counts for every `--fail-on` kind, because cluster-admin implies them all and the weaker findings are left out. A `--subject` that is not in the input gets a warning; with `--fail-on`, one that cannot be read, or that has neither itself nor any of its groups in the input, exits `2`. When `--max-findings` stops the search before every subject was checked, `--fail-on` fails closed: exit `1` if a kept finding matches, otherwise `2`. SARIF output then has `executionSuccessful: false`, and JSON has `"truncated": true`.

`rbac-paths rules` prints the rule table below.

## How paths are found

Each subject is a node: every service account, every user and group named in a binding, and the default service account of every namespace. Edges are the documented steps below. The search is breadth-first, so every printed path is minimal: no printed path contains a shorter path from the same subject to the same target. A target is also left out when a stronger one, such as cluster-admin, is reached in as few steps.

A path whose first step is group membership is printed once, under the group. For `system:serviceaccounts:<namespace>` the members found in the input are listed.

The matcher follows the Kubernetes RBAC authorizer: `*` in verbs, API groups and resources; subresources such as `pods/exec`, where `pods` alone does not match and `*/exec` does; `resourceNames`, which never limit a top-level `create`; aggregated ClusterRoles, resolved transitively and safely through cycles; RoleBindings to ClusterRoles, which grant only in the binding's namespace and never cluster-scoped resources; a ServiceAccount subject without a namespace in a RoleBinding; and a `User` named `system:serviceaccount:<namespace>:<name>`, which is that service account.

## Rules

Targets end a path. Steps move from one subject to another, or to the ability to run pods in a namespace. Every rule is a documented Kubernetes RBAC escalation technique. There are no heuristics and no scores.

| ID | Kind | Needs | Source |
|---|---|---|---|
| `cluster-admin` | target | a ClusterRoleBinding to a role with a rule of verbs `*`, apiGroups `*` and resources `*`, with no resourceNames | [Kubernetes: user-facing roles](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#user-facing-roles) |
| `secrets` | target | `get`, `list` or `watch` on `secrets`. `list` and `watch` return every value | [Kubernetes: listing secrets](https://kubernetes.io/docs/concepts/security/rbac-good-practices/#listing-secrets) |
| `pods-exec` | target | `create` on `pods/exec` or `pods/attach` | [Threat Matrix for Kubernetes: exec into container](https://microsoft.github.io/Threat-Matrix-for-Kubernetes/techniques/Exec%20into%20container/) |
| `bind` | target | `bind` on `roles` or `clusterroles` | [Kubernetes: bind verb](https://kubernetes.io/docs/concepts/security/rbac-good-practices/#bind-verb) |
| `escalate` | target | `escalate` on `roles` or `clusterroles` | [Kubernetes: escalate verb](https://kubernetes.io/docs/concepts/security/rbac-good-practices/#escalate-verb) |
| `impersonate` | target | `impersonate` on `users`, `groups` or `serviceaccounts` | [Kubernetes: impersonate verb](https://kubernetes.io/docs/concepts/security/rbac-good-practices/#impersonate-verb) |
| `nodes-proxy` | target | `get` or `create` on `nodes/proxy`. `get` alone reaches the kubelet API | [Kubernetes: proxy subresource of nodes](https://kubernetes.io/docs/concepts/security/rbac-good-practices/#access-to-proxy-subresource-of-nodes) |
| `rbac-write` | target | `create`, `update` or `patch` on `roles`, `clusterroles`, `rolebindings` or `clusterrolebindings` | [Kubernetes: privilege escalation prevention](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#privilege-escalation-prevention-and-bootstrapping) |
| `webhook-write` | target | `create`, `update` or `patch` on `mutatingwebhookconfigurations` or `validatingwebhookconfigurations` | [Kubernetes: control admission webhooks](https://kubernetes.io/docs/concepts/security/rbac-good-practices/#control-admission-webhooks) |
| `group-member` | step | a service account is in `system:serviceaccounts`, `system:serviceaccounts:<namespace>` and `system:authenticated`; a user is in `system:authenticated` | [Kubernetes: service account permissions](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#service-account-permissions) |
| `workload-create` | step | `create` on pods, deployments, replicasets, statefulsets, daemonsets, jobs, cronjobs or replicationcontrollers | [Kubernetes: workload creation](https://kubernetes.io/docs/concepts/security/rbac-good-practices/#workload-creation) |
| `mount-token` | step | the ability to run pods in the service account's namespace | [Kubernetes: escalation paths](https://kubernetes.io/docs/reference/access-authn-authz/authorization/#escalation-paths) |
| `mount-secrets` | step | the ability to run pods in the Secret's namespace | [Kubernetes: escalation paths](https://kubernetes.io/docs/reference/access-authn-authz/authorization/#escalation-paths) |
| `token-request` | step | `create` on `serviceaccounts/token` | [Kubernetes: token request](https://kubernetes.io/docs/concepts/security/rbac-good-practices/#token-request) |
| `exec-token` | step | `create` on `pods/exec` for a running pod whose service account token is mounted | [Threat Matrix for Kubernetes: container service account](https://microsoft.github.io/Threat-Matrix-for-Kubernetes/techniques/container%20service%20account/) |

`bind`, `escalate`, `impersonate`, `rbac-write` and `webhook-write` end a path rather than continue it, because what they lead to depends on what the subject then chooses to create.

## Limits

- **RBAC only.** Other authorizers (Node, webhook, ABAC), admission policy and Pod Security are not read. A Pod Security policy may block the pod a `workload-create` path needs.
- **`system:masters`** bypasses RBAC and is not visible in RBAC objects.
- **Group membership** from your identity provider is not in the input. A group is reported as a subject of its own.
- **Not modelled:** privileged pods and node escape, `hostPath` and persistent volume abuse, certificate signing requests, `update` or `patch` on existing workloads, namespace label changes, custom resources and their controllers, `serviceaccounts` token Secrets, `get` on `pods/exec`, which allowed exec over WebSocket before Kubernetes 1.30, and `patch` or `update` on `pods/ephemeralcontainers`, which adds a container to a running pod and so reaches its service account token.
- **Pods** count for `exec-token` only when they run, or have no phase, and mount a token by their own or their service account's `automountServiceAccountToken`.
- **Live mode** supports token, token file, client certificate and exec credential plugins. The legacy `auth-provider` and basic authentication are refused. An exec plugin from your kubeconfig runs on your machine, as it does for `kubectl`.
- **Big input** is bounded: 256 MB, 500,000 objects, 2,000,000 graph steps and 5 minutes by default. Past a limit the run stops with an error that names it, rather than printing a partial answer.

## License

Apache License 2.0. See `LICENSE` and `NOTICE`.
