// Package conformance runs the Gateway API conformance test suite against
// the minkgw implementation.
package conformance

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	v1 "sigs.k8s.io/gateway-api/apis/v1"
	"sigs.k8s.io/gateway-api/conformance"
	confv1 "sigs.k8s.io/gateway-api/conformance/apis/v1"
	"sigs.k8s.io/gateway-api/conformance/utils/suite"
	"sigs.k8s.io/gateway-api/pkg/features"
)

func TestConformance(t *testing.T) {
	opts := conformance.DefaultOptions(t)

	// Gateway class name matching our controller
	opts.GatewayClassName = "minkgw"

	// Every conformance profile Gateway API v1.7 defines.
	profiles := []suite.ConformanceProfileName{
		suite.GatewayHTTPConformanceProfileName,
		suite.GatewayTLSConformanceProfileName,
		suite.GatewayGRPCConformanceProfileName,
		suite.GatewayTCPConformanceProfileName,
		suite.GatewayUDPConformanceProfileName,
	}

	// Declare supported features. Core features (SupportGateway, SupportHTTPRoute)
	// must be listed explicitly when using SupportedFeatures, otherwise the suite
	// skips core tests. Extended features enable additional test coverage.
	opts.SupportedFeatures = []features.FeatureName{
		// Core
		features.SupportGateway,
		features.SupportGatewayHTTPListenerIsolation,
		features.SupportGatewayInfrastructure,
		features.SupportGatewayAddressEmpty,
		features.SupportGatewayStaticAddresses,
		features.SupportGatewayHTTPSListenerDetectMisdirectedRequests,
		features.SupportGatewayRouteHostnameIntersectionPrecedence,
		features.SupportListenerSet,
		features.SupportHTTPRoute,
		features.SupportReferenceGrant,
		// Extended: redirect status codes
		features.SupportHTTPRoute303RedirectStatusCode,
		features.SupportHTTPRoute307RedirectStatusCode,
		features.SupportHTTPRoute308RedirectStatusCode,
		// Extended: matching
		features.SupportHTTPRouteMethodMatching,
		features.SupportHTTPRouteQueryParamMatching,
		features.SupportHTTPRouteDestinationPortMatching,
		features.SupportHTTPRouteParentRefPort,
		// Extended: filters
		features.SupportHTTPRouteRequestMirror,
		features.SupportHTTPRouteRequestMultipleMirrors,
		features.SupportHTTPRouteRequestPercentageMirror,
		features.SupportHTTPRouteRequestTimeout,
		features.SupportHTTPRouteBackendTimeout,
		features.SupportHTTPRouteHostRewrite,
		features.SupportHTTPRoutePathRedirect,
		features.SupportHTTPRoutePathRewrite,
		features.SupportHTTPRouteBackendURLRewrite,
		features.SupportHTTPRoutePortRedirect,
		features.SupportHTTPRouteSchemeRedirect,
		features.SupportHTTPRouteResponseHeaderModification,
		features.SupportHTTPRouteBackendRequestHeaderModification,
		// Extended: named rules
		features.SupportHTTPRouteNamedRouteRule,
		// Extended: backend protocols
		features.SupportHTTPRouteBackendProtocolH2C,
		features.SupportHTTPRouteBackendProtocolWebSocket,
		// Extended: CORS
		features.SupportHTTPRouteCORS,
		// Extended: rule-level retry on upstream status codes and connection errors
		// (HTTPRouteRetryBackoff is not claimed).
		features.SupportHTTPRouteRetryCodes,
		features.SupportHTTPRouteRetryConnectionError,
		// Extended: port 8080 (non-standard listener port)
		features.SupportGatewayPort8080,
		// TLS
		features.SupportTLSRoute,
		features.SupportTLSRouteModeTerminate,
		features.SupportTLSRouteModeMixed,
		// gRPC
		features.SupportGRPCRoute,
		features.SupportGRPCRouteNamedRouteRule,
		features.SupportGRPCRouteRequestHeaderModifier,
		// BackendTLSPolicy
		features.SupportBackendTLSPolicy,
		features.SupportBackendTLSPolicySANValidation,
		// mTLS: Gateway spec.tls.frontend (client certificate validation, strict and
		// AllowInsecureFallback) and spec.tls.backend.clientCertificateRef.
		features.SupportGatewayFrontendClientCertificateValidation,
		features.SupportGatewayFrontendClientCertificateValidationInsecureFallback,
		features.SupportGatewayBackendClientCertificate,
		// L4: TCPRoute and UDPRoute (GATEWAY-TCP / GATEWAY-UDP profiles).
		features.SupportTCPRoute,
		features.SupportUDPRoute,
	}

	usableAddr := strings.TrimSpace(os.Getenv("CONFORMANCE_USABLE_ADDRESS"))
	unusableAddr := strings.TrimSpace(os.Getenv("CONFORMANCE_UNUSABLE_ADDRESS"))
	if usableAddr == "" || unusableAddr == "" {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		allocated := make(map[netip.Addr]struct{})
		if svcs, err := opts.Clientset.CoreV1().Services("").List(ctx, metav1.ListOptions{}); err == nil {
			for _, svc := range svcs.Items {
				for _, rawIP := range svc.Spec.ClusterIPs {
					if addr, parseErr := netip.ParseAddr(rawIP); parseErr == nil {
						allocated[addr] = struct{}{}
					}
				}
				if addr, parseErr := netip.ParseAddr(svc.Spec.ClusterIP); parseErr == nil {
					allocated[addr] = struct{}{}
				}
			}
		}

		var cidrs []string
		if sc, err := opts.Clientset.NetworkingV1().ServiceCIDRs().Get(ctx, "kubernetes", metav1.GetOptions{}); err == nil {
			cidrs = append(cidrs, sc.Spec.CIDRs...)
		} else if scList, listErr := opts.Clientset.NetworkingV1().ServiceCIDRs().List(ctx, metav1.ListOptions{}); listErr == nil {
			for _, item := range scList.Items {
				cidrs = append(cidrs, item.Spec.CIDRs...)
			}
		}

		var fallbackClusterIP string
		if k8sSvc, err := opts.Clientset.CoreV1().Services("default").Get(ctx, "kubernetes", metav1.GetOptions{}); err == nil {
			fallbackClusterIP = k8sSvc.Spec.ClusterIP
		}

		autoUsable, autoUnusable, err := pickStaticTestAddresses(cidrs, fallbackClusterIP, allocated)
		if err != nil {
			t.Fatalf("failed to resolve static conformance test addresses: %v", err)
		}
		if usableAddr == "" {
			usableAddr = autoUsable
		}
		if unusableAddr == "" {
			unusableAddr = autoUnusable
		}
	}

	ipAddrType := v1.IPAddressType
	opts.UsableNetworkAddresses = []v1.GatewaySpecAddress{{
		Type:  &ipAddrType,
		Value: usableAddr,
	}}
	opts.UnusableNetworkAddresses = []v1.GatewaySpecAddress{{
		Type:  &ipAddrType,
		Value: unusableAddr,
	}}
	t.Logf("Using static test addresses: usable=%s unusable=%s", usableAddr, unusableAddr)

	// Allow skipping profiles via env var
	skip := map[suite.ConformanceProfileName]bool{
		suite.GatewayTLSConformanceProfileName:  os.Getenv("CONFORMANCE_SKIP_TLS") == "true",
		suite.GatewayGRPCConformanceProfileName: os.Getenv("CONFORMANCE_SKIP_GRPC") == "true",
	}
	opts.ConformanceProfiles = nil
	for _, p := range profiles {
		if !skip[p] {
			opts.ConformanceProfiles = append(opts.ConformanceProfiles, p)
		}
	}

	// Implementation metadata for the report. Upstream requires a snapshot
	// (tag or commit) as the version: `make conformance-run` passes the chart's
	// release tag; ad-hoc runs report "dev".
	version := os.Getenv("CONFORMANCE_IMPL_VERSION")
	if version == "" {
		version = "dev"
	}
	opts.Implementation = confv1.Implementation{
		Organization: "minkgw",
		Project:      "minkgw",
		URL:          "https://github.com/minkgw/minkgw",
		Version:      version,
		Contact:      []string{"@vicaya"},
	}

	// Test isolation: give the controller time to process deletions between
	// tests. Without this, stale routes from the previous test can interfere
	// with the next test's routing expectations.
	opts.TimeoutConfig.TestIsolation = 2 * time.Second

	// Enable report generation for potential upstream submission
	opts.ReportOutputPath = "./conformance-report.yaml"

	// TODO(gateway-api v1.8): set Implementation.SecurityContact directly once
	// sigs.k8s.io/gateway-api/conformance includes the SecurityContact field.
	// Registered before RunConformanceWithOptions so Go's LIFO t.Cleanup order
	// runs this after the suite writes opts.ReportOutputPath.
	const securityContact = "security@skyc2.com"
	t.Cleanup(func() {
		if err := injectReportSecurityContact(opts.ReportOutputPath, securityContact); err != nil {
			if errors.Is(err, os.ErrNotExist) && t.Failed() {
				return
			}
			t.Errorf("failed to inject securityContact into %s: %v", opts.ReportOutputPath, err)
		}
	})

	conformance.RunConformanceWithOptions(t, opts)
}
