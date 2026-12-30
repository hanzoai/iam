// SPDX-License-Identifier: MIT OR Apache-2.0
package oidc

import (
	"net/url"
	"os"
	"slices"
	"strings"

	policy "hanzo.ai/authz"
	fr "hanzo.ai/ci/factoryrelease"
	"hanzo.ai/iam/pkg/schema"
)

const (
	releaseIssuerEnv  = "IAM_FACTORY_WORKLOAD_ISSUER"
	pullSubject       = "hanzo/hanzo-cloud-puller"
	cloudPullScope    = "oci:pull:hanzo-inc/cloud"
	sourceScope       = fr.SourceScope
	submitScope       = fr.SubmitScope
	statusScope       = fr.StatusScope
	checksClaimScope  = fr.ChecksClaimScope
	checksReportScope = fr.ChecksReportScope
	checksSourceScope = fr.ChecksSourceScope
	pushScope         = fr.PushScope
)

// Preserve the original membership granularity before projecting orgs into
// the JWT. The wire format has no workspace or project fields on an OrgRef.
func releaseMembership(sub string, rows []*schema.Membership) bool {
	if len(rows) != 1 || rows[0] == nil {
		return false
	}
	m := rows[0]
	return m.User == sub && m.Org == "hanzo" && m.Role == "member" && m.Workspace == "" && m.Project == ""
}

func privateFactoryOperation(name string) bool {
	switch name {
	case sourceScope, submitScope, statusScope, checksClaimScope, checksReportScope, checksSourceScope, pushScope:
		return true
	}
	return false
}

// Check every component so adding another scope cannot bypass the private
// listener. Most IAM tokens carry no Factory scope.
func privateReleaseScope(scope string) bool {
	if strings.Contains(scope, "_factory_") {
		for _, name := range strings.Fields(scope) {
			if privateFactoryOperation(name) {
				return true
			}
		}
	}
	return false
}

// Only the puller is single-purpose. Other Git and Cloud operations keep
// the ordinary machine policy unless asking for one of the protected scopes.
func protectedRelease(app *schema.Application, scope string) bool {
	if app.GetId() == pullSubject {
		return true
	}
	for _, s := range strings.Fields(scope) {
		if s == cloudPullScope || privateFactoryOperation(s) {
			return true
		}
	}
	return false
}

func trustedReleaseCluster(pin string, k *cluster) bool {
	u, err := url.Parse(pin)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil &&
		u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && !strings.ContainsAny(pin, "*?#") &&
		pin == normalizeIssuer(pin) && pin != githubIssuer && pin != factoryIssuer &&
		k != nil && k.exactIssuer && pin == k.iss
}

// Verify the extra restrictions after ordinary cluster signature, workload
// mapping, application, scope and issuer validation. A pin alone grants nothing.
func releaseWorkload(app *schema.Application, scope, resource, issuer string, c *assertionClaims, k *cluster, member bool) bool {
	pin := os.Getenv(releaseIssuerEnv)
	if !trustedReleaseCluster(pin, k) || c.Issuer != pin ||
		len(c.Audience) != 1 || c.Audience[0] != issuer || issuer == pin ||
		(c.verifiedAlgorithm != algMLDSA65 && c.verifiedAlgorithm != policy.AlgMLDSA65) {
		return false
	}
	return releaseApplication(app, scope, resource, member)
}

func releaseApplication(app *schema.Application, scope, resource string, member bool) bool {
	if !member || app.Organization != "hanzo" || app.Owner != "hanzo" || app.Spans() {
		return false
	}
	held, _ := grantable(app)
	if !slices.Contains(held, scope) {
		return false
	}
	switch scope {
	case cloudPullScope:
		return app.GetId() == pullSubject && app.ClientSecret == "" && len(held) == 1 && resource == "https://oci.hanzo.ai"
	case sourceScope, checksClaimScope, checksReportScope, checksSourceScope, pushScope:
		return app.GetId() == "hanzo/hanzo-cloud" && resource == "hanzo-git"
	case submitScope, statusScope:
		return app.GetId() == "hanzo/hanzo-git" && resource == "hanzo-cloud"
	}
	return false
}
