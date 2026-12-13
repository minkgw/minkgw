package conformance

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPickStaticTestAddresses(t *testing.T) {
	t.Run("k3s default 10.43.0.0/16", func(t *testing.T) {
		usable, unusable, err := pickStaticTestAddresses([]string{"10.43.0.0/16"}, "", nil)
		require.NoError(t, err)
		require.Equal(t, "10.43.255.245", usable)
		require.Equal(t, "198.51.100.1", unusable)
	})

	t.Run("/24 ServiceCIDR picks high unused host", func(t *testing.T) {
		usable, unusable, err := pickStaticTestAddresses([]string{"10.96.5.0/24"}, "", nil)
		require.NoError(t, err)
		require.Equal(t, "10.96.5.245", usable)
		require.Equal(t, "198.51.100.1", unusable)
	})

	t.Run("skips already allocated ClusterIPs", func(t *testing.T) {
		allocated := map[netip.Addr]struct{}{
			netip.MustParseAddr("10.43.255.245"): {},
			netip.MustParseAddr("10.43.255.244"): {},
		}
		usable, unusable, err := pickStaticTestAddresses([]string{"10.43.0.0/16"}, "", allocated)
		require.NoError(t, err)
		require.Equal(t, "10.43.255.243", usable)
		require.Equal(t, "198.51.100.1", unusable)
	})

	t.Run("falls back to default/kubernetes ClusterIP when ServiceCIDR list is empty", func(t *testing.T) {
		allocated := map[netip.Addr]struct{}{
			netip.MustParseAddr("10.43.0.245"): {},
		}
		usable, unusable, err := pickStaticTestAddresses(nil, "10.43.0.1", allocated)
		require.NoError(t, err)
		require.Equal(t, "10.43.0.244", usable)
		require.Equal(t, "198.51.100.1", unusable)
	})

	t.Run("switches unusable IP if ServiceCIDR overlaps 198.51.100.0/24", func(t *testing.T) {
		usable, unusable, err := pickStaticTestAddresses([]string{"198.51.100.0/24"}, "", nil)
		require.NoError(t, err)
		require.Equal(t, "198.51.100.245", usable)
		require.Equal(t, "203.0.113.1", unusable)
	})

	t.Run("errors when neither ServiceCIDR nor fallback IP is present", func(t *testing.T) {
		_, _, err := pickStaticTestAddresses(nil, "", nil)
		require.Error(t, err)
	})
}
