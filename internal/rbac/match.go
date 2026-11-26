// Package rbac decides what a Kubernetes RBAC rule allows. It follows the
// matching rules of the Kubernetes RBAC authorizer, as documented in
// https://kubernetes.io/docs/reference/access-authn-authz/rbac/#referring-to-resources
//
//   - A verb, API group or resource of "*" matches every value.
//   - A resource names a subresource as "pods/exec". "pods" alone does not
//     match "pods/exec". "*/exec" matches the exec subresource of any resource.
//   - An empty resourceNames list matches every name. A non-empty list
//     matches only those names. A request without a name, such as a list or
//     a top-level create, has the name "", so it matches only a list that
//     contains the empty string.
//   - Matching is case-sensitive.
package rbac

import (
	"slices"

	"github.com/denisrastezh/rbac-paths/internal/k8s"
)

// All is the RBAC wildcard.
const All = "*"

// Request is one API request an RBAC rule may allow.
type Request struct {
	Verb        string
	APIGroup    string
	Resource    string
	Subresource string
	// Name is empty for a request without a name, such as a top-level create
	// or a list.
	Name string
}

func verbMatches(r *k8s.PolicyRule, verb string) bool {
	for _, v := range r.Verbs {
		if v == All || v == verb {
			return true
		}
	}
	return false
}

func groupMatches(r *k8s.PolicyRule, group string) bool {
	for _, g := range r.APIGroups {
		if g == All || g == group {
			return true
		}
	}
	return false
}

func resourceMatches(r *k8s.PolicyRule, resource, sub string) bool {
	combined := resource
	if sub != "" {
		combined = resource + "/" + sub
	}
	for _, res := range r.Resources {
		if res == All || res == combined {
			return true
		}
		if sub != "" && res == "*/"+sub {
			return true
		}
	}
	return false
}

func nameMatches(r *k8s.PolicyRule, name string) bool {
	return len(r.ResourceNames) == 0 || slices.Contains(r.ResourceNames, name)
}

// unnamed reports whether requests of this kind carry no object name: list,
// watch, deletecollection and a top-level create. Every other request names
// its object.
func unnamed(q Request) bool {
	switch q.Verb {
	case "list", "watch", "deletecollection":
		return true
	case "create":
		return q.Subresource == ""
	}
	return false
}

// Allows reports whether the rule allows the request.
func Allows(r *k8s.PolicyRule, q Request) bool {
	return verbMatches(r, q.Verb) && groupMatches(r, q.APIGroup) &&
		resourceMatches(r, q.Resource, q.Subresource) && nameMatches(r, q.Name)
}

// Names is the set of object names a rule allows for one kind of request.
// A nil Names with OK set means every name.
type Names struct {
	OK    bool
	All   bool
	Names []string
}

// AllowedNames reports which names the rule allows for requests that match q
// in everything but the name.
//
// A request without a name matches a resourceNames entry only if that entry
// is the empty string, as in the Kubernetes authorizer. Such an entry turns
// a list or a top-level create into one with no name limit. Otherwise a
// top-level create, which carries no name, is not allowed by a rule with
// resourceNames, and a list or watch is allowed only for the named objects,
// through a metadata.name field selector.
func AllowedNames(r *k8s.PolicyRule, q Request) Names {
	if !verbMatches(r, q.Verb) || !groupMatches(r, q.APIGroup) || !resourceMatches(r, q.Resource, q.Subresource) {
		return Names{}
	}
	if len(r.ResourceNames) == 0 {
		return Names{OK: true, All: true}
	}
	if unnamed(q) {
		if slices.Contains(r.ResourceNames, "") {
			return Names{OK: true, All: true}
		}
		if q.Verb == "create" || q.Verb == "deletecollection" {
			return Names{}
		}
	}
	var names []string
	for _, n := range r.ResourceNames {
		if n != "" {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return Names{}
	}
	slices.Sort(names)
	return Names{OK: true, Names: slices.Compact(names)}
}

// IsFullWildcard reports whether the rule allows every verb on every
// resource in every API group with no name limit: the rule of the built-in
// cluster-admin ClusterRole.
func IsFullWildcard(r *k8s.PolicyRule) bool {
	return slices.Contains(r.Verbs, All) && slices.Contains(r.APIGroups, All) &&
		slices.Contains(r.Resources, All) && len(r.ResourceNames) == 0
}
