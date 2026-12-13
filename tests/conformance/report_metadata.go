package conformance

import (
	"fmt"
	"os"
	"strings"

	"sigs.k8s.io/yaml"
)

// injectReportSecurityContact adds implementation.securityContact to the YAML
// conformance report at reportPath. Gateway API v1.7.0's confv1.Implementation
// struct predates the SecurityContact field (added upstream in
// kubernetes-sigs/gateway-api#5463 for v1.8), so the generated report is
// post-processed after the suite writes it.
func injectReportSecurityContact(reportPath, securityContact string) error {
	if strings.TrimSpace(securityContact) == "" {
		return fmt.Errorf("securityContact cannot be empty")
	}

	raw, err := os.ReadFile(reportPath)
	if err != nil {
		return fmt.Errorf("read conformance report %s: %w", reportPath, err)
	}

	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("unmarshal conformance report %s: %w", reportPath, err)
	}

	impl, ok := doc["implementation"].(map[string]any)
	if !ok {
		return fmt.Errorf("conformance report %s missing implementation mapping", reportPath)
	}

	impl["securityContact"] = securityContact

	out, err := yaml.Marshal(doc)
	if err != nil {
		return fmt.Errorf("marshal conformance report %s: %w", reportPath, err)
	}

	if err := os.WriteFile(reportPath, out, 0o600); err != nil {
		return fmt.Errorf("write conformance report %s: %w", reportPath, err)
	}

	return nil
}
