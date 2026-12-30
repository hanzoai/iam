package oidc

import (
	"errors"
	"strings"

	"hanzo.ai/iam/pkg/schema"
)

// A relying party that is a forge (git.hanzo.ai) reads a token's `scope` claim in
// its own vocabulary: `read:<area>`, `write:<area>`, `public-only` and `all`. The
// claim is one space-separated list (RFC 9068 §2.2.3) in which these ride beside
// the OIDC scopes; there is no second token format.
//
// IAM is the issuer, so IAM is where a request is held to what the application
// may be granted. An OIDC scope is untouched. A forge scope is kept only when the
// application lists it in its Scopes (the same list that bounds a device grant
// and a dynamic client), so a client asking for `all` gets it only if an
// administrator put `all` on that application. read:admin and write:admin, which
// the forge reads as site administration, are granted only to a platform
// application, and a Signer signs them for nobody else (jwt.go). The forge then
// narrows once more to the holder's role; scope only ever narrows.

// forgeAreas are the areas the forge's `read:`/`write:` scopes name.
var forgeAreas = map[string]bool{
	"activitypub": true, "admin": true, "issue": true, "misc": true,
	"notification": true, "organization": true, "package": true,
	"repository": true, "user": true,
}

// isForgeScope reports whether s is spelled in the forge's vocabulary.
func isForgeScope(s string) bool {
	if releaseScope(s) {
		return true
	}
	if s == "all" || s == "public-only" {
		return true
	}
	verb, area, ok := strings.Cut(s, ":")
	return ok && (verb == "read" || verb == "write") && forgeAreas[area]
}

// grantable is what an application may be granted of the scopes it declares: each
// declared name that is one scope-token (schema.ScopeToken), in declared order
// without repeats, less read:admin and write:admin unless the application is one
// of the platform's own (schema.ReservedScope, Application.Platform). declares
// reports whether it declares any scope at all, one it may not be granted
// included: such an application is held to its declaration, never read as one
// that declares nothing.
func grantable(app *schema.Application) (held []string, declares bool) {
	if app == nil {
		return nil, false
	}
	seen := map[string]bool{}
	for _, s := range app.Scopes {
		if s == nil {
			continue
		}
		name := strings.TrimSpace(s.Name)
		if name == "" {
			continue
		}
		declares = true
		if seen[name] || !schema.ScopeToken(name) || (schema.ReservedScope(name) && !app.Platform) {
			continue
		}
		seen[name] = true
		held = append(held, name)
	}
	return held, declares
}

// within is asked held to held, in the order asked and without repeats. A scope
// passes when held, when it is read:X and write:X is held (read is the narrower
// of the pair), or when pass says it is not held to the application.
func within(held, asked []string, pass func(string) bool) []string {
	set := map[string]bool{}
	for _, s := range held {
		set[s] = true
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range asked {
		if seen[s] {
			continue
		}
		if !set[s] && !(strings.HasPrefix(s, "read:") && set["write:"+s[len("read:"):]]) && !pass(s) {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// forgeScoped is scope with every forge scope the application may not be granted
// (grantable) taken out, in the order asked and without repeats. A scope outside the
// forge's vocabulary is not IAM's to trim here.
func forgeScoped(app *schema.Application, scope string) string {
	held, _ := grantable(app)
	return strings.Join(within(held, strings.Fields(scope), func(s string) bool { return !isForgeScope(s) }), " ")
}

// machineScope resolves the OAuth scope for a machine grant (client_credentials
// or jwt-bearer workload) against the application's declared Scopes.
//
// When an application declares no Scopes, only legacy scopes retain forgeScoped behavior
// so existing unrestricted service identities continue unchanged.
// When an application declares Scopes, what it may be granted of them (grantable)
// is its hard ceiling:
//   - omitting `scope` defaults to that (RFC 6749 §3.3) so a caller cannot
//     escape restriction by leaving `scope` empty;
//   - requesting scopes narrows strictly to it (read:X admitted under held
//     write:X); requesting only scopes outside it fails closed.
func machineScope(app *schema.Application, asked string) (string, error) {
	held, declares := grantable(app)
	if !declares {
		for _, s := range strings.Fields(asked) {
			if releaseScope(s) {
				return "", errors.New("release scope must be declared by this application")
			}
		}
		return forgeScoped(app, asked), nil
	}
	fields := strings.Fields(asked)
	if len(fields) == 0 {
		fields = held
	}
	out := within(held, fields, func(string) bool { return false })
	if len(out) == 0 {
		return "", errors.New("requested scope is not permitted for this application")
	}
	return strings.Join(out, " "), nil
}

// releaseScope reserves exact Factory operations and the OCI pull namespace.
// An undeclared machine must fail the grant outright, since stripping its
// only scope can otherwise produce an unscoped application credential.
func releaseScope(s string) bool {
	switch s {
	case "factory:publish", "oci:pull":
		return true
	}
	return privateFactoryOperation(s) || strings.HasPrefix(s, "oci:pull:")
}
