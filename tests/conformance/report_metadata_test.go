package conformance

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	confv1 "sigs.k8s.io/gateway-api/conformance/apis/v1"
	"sigs.k8s.io/yaml"
)

func TestInjectReportSecurityContact(t *testing.T) {
	t.Run("injects securityContact while preserving report fields", func(t *testing.T) {
		report := confv1.ConformanceReport{
			TypeMeta: metav1.TypeMeta{
				APIVersion: confv1.GroupVersion.String(),
				Kind:       "ConformanceReport",
			},
			Implementation: confv1.Implementation{
				Organization: "minkgw",
				Project:      "minkgw",
				URL:          "https://github.com/minkgw/minkgw",
				Version:      "v0.7.0",
				Contact:      []string{"@vicaya"},
			},
			Date:              "2026-12-13T23:00:00Z",
			GatewayAPIVersion: "v1.7.0",
			GatewayAPIChannel: "experimental",
			Mode:              "default",
			ProfileReports: []confv1.ProfileReport{
				{
					Name:    "GATEWAY-HTTP",
					Summary: "Core tests succeeded. Extended tests succeeded.",
					Core: confv1.Status{
						Result: confv1.Success,
						Statistics: confv1.Statistics{
							Passed:  40,
							Skipped: 0,
							Failed:  0,
						},
					},
					Extended: &confv1.ExtendedStatus{
						Status: confv1.Status{
							Result: confv1.Success,
							Statistics: confv1.Statistics{
								Passed:  64,
								Skipped: 0,
								Failed:  0,
							},
						},
						SupportedFeatures: []string{"GatewayAddressEmpty", "HTTPRouteCORS"},
					},
				},
			},
		}

		initial, err := yaml.Marshal(report)
		require.NoError(t, err)

		reportPath := filepath.Join(t.TempDir(), "conformance-report.yaml")
		require.NoError(t, os.WriteFile(reportPath, initial, 0o600))

		require.NoError(t, injectReportSecurityContact(reportPath, "security@skyc2.com"))

		updated, err := os.ReadFile(reportPath)
		require.NoError(t, err)

		var doc map[string]any
		require.NoError(t, yaml.Unmarshal(updated, &doc))
		impl, ok := doc["implementation"].(map[string]any)
		require.True(t, ok)
		require.Equal(t, "security@skyc2.com", impl["securityContact"])
		require.Equal(t, []any{"@vicaya"}, impl["contact"])

		var parsed confv1.ConformanceReport
		require.NoError(t, yaml.Unmarshal(updated, &parsed))
		require.Equal(t, report, parsed)

		text := string(updated)
		projectIdx := strings.Index(text, "  project: minkgw\n")
		secIdx := strings.Index(text, "  securityContact: security@skyc2.com\n")
		urlIdx := strings.Index(text, "  url: https://github.com/minkgw/minkgw\n")
		require.NotEqual(t, -1, projectIdx)
		require.NotEqual(t, -1, secIdx)
		require.NotEqual(t, -1, urlIdx)
		require.Less(t, projectIdx, secIdx)
		require.Less(t, secIdx, urlIdx)
	})

	t.Run("runs after inner report-writing cleanup", func(t *testing.T) {
		reportPath := filepath.Join(t.TempDir(), "conformance-report.yaml")

		t.Run("cleanup order", func(t *testing.T) {
			t.Cleanup(func() {
				require.NoError(t, injectReportSecurityContact(reportPath, "security@skyc2.com"))
			})

			t.Cleanup(func() {
				raw, err := yaml.Marshal(confv1.ConformanceReport{
					TypeMeta: metav1.TypeMeta{
						APIVersion: confv1.GroupVersion.String(),
						Kind:       "ConformanceReport",
					},
					Implementation: confv1.Implementation{
						Organization: "minkgw",
						Project:      "minkgw",
						URL:          "https://github.com/minkgw/minkgw",
						Version:      "dev",
						Contact:      []string{"@vicaya"},
					},
					GatewayAPIVersion: "v1.7.0",
					GatewayAPIChannel: "experimental",
					Mode:              "default",
				})
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(reportPath, raw, 0o600))
			})
		})

		raw, err := os.ReadFile(reportPath)
		require.NoError(t, err)

		var doc map[string]any
		require.NoError(t, yaml.Unmarshal(raw, &doc))
		impl, ok := doc["implementation"].(map[string]any)
		require.True(t, ok)
		require.Equal(t, "security@skyc2.com", impl["securityContact"])
		require.Equal(t, []any{"@vicaya"}, impl["contact"])
	})

	t.Run("errors when report file is missing", func(t *testing.T) {
		err := injectReportSecurityContact(filepath.Join(t.TempDir(), "missing.yaml"), "security@skyc2.com")
		require.Error(t, err)
		require.True(t, errors.Is(err, os.ErrNotExist))
	})

	t.Run("errors when implementation mapping is missing", func(t *testing.T) {
		reportPath := filepath.Join(t.TempDir(), "conformance-report.yaml")
		require.NoError(t, os.WriteFile(reportPath, []byte("kind: ConformanceReport\n"), 0o600))

		err := injectReportSecurityContact(reportPath, "security@skyc2.com")
		require.Error(t, err)
	})

	t.Run("errors on invalid YAML", func(t *testing.T) {
		reportPath := filepath.Join(t.TempDir(), "conformance-report.yaml")
		require.NoError(t, os.WriteFile(reportPath, []byte("implementation: [unclosed\n"), 0o600))

		err := injectReportSecurityContact(reportPath, "security@skyc2.com")
		require.Error(t, err)
	})

	t.Run("errors on empty or whitespace securityContact", func(t *testing.T) {
		reportPath := filepath.Join(t.TempDir(), "conformance-report.yaml")
		require.NoError(t, os.WriteFile(reportPath, []byte("implementation:\n  project: minkgw\n"), 0o600))

		require.Error(t, injectReportSecurityContact(reportPath, ""))
		require.Error(t, injectReportSecurityContact(reportPath, "   \t\n"))
	})
}
