package conformance

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// pickStaticTestAddresses selects a usable static ClusterIP from the cluster's
// ServiceCIDRs (falling back to a /24 or /112 around fallbackClusterIP) and an
// unusable IP outside every cluster ServiceCIDR for the GatewayStaticAddresses
// conformance test.
func pickStaticTestAddresses(
	serviceCIDRs []string,
	fallbackClusterIP string,
	allocated map[netip.Addr]struct{},
) (usable string, unusable string, err error) {
	used := make(map[netip.Addr]struct{}, len(allocated)+1)
	for addr := range allocated {
		if addr.IsValid() {
			used[addr] = struct{}{}
		}
	}

	var prefixes []netip.Prefix
	var v4Prefix, v6Prefix netip.Prefix
	for _, raw := range serviceCIDRs {
		p, parseErr := netip.ParsePrefix(raw)
		if parseErr != nil {
			continue
		}
		p = p.Masked()
		prefixes = append(prefixes, p)
		if p.Addr().Is4() && !v4Prefix.IsValid() {
			v4Prefix = p
		} else if p.Addr().Is6() && !v6Prefix.IsValid() {
			v6Prefix = p
		}
	}

	var chosenPrefix netip.Prefix
	switch {
	case v4Prefix.IsValid():
		chosenPrefix = v4Prefix
	case v6Prefix.IsValid():
		chosenPrefix = v6Prefix
	case fallbackClusterIP != "":
		fbAddr, parseErr := netip.ParseAddr(fallbackClusterIP)
		if parseErr != nil {
			return "", "", fmt.Errorf("invalid fallback cluster IP %q: %w", fallbackClusterIP, parseErr)
		}
		used[fbAddr] = struct{}{}
		if fbAddr.Is4() {
			chosenPrefix = netip.PrefixFrom(fbAddr, 24).Masked()
		} else {
			chosenPrefix = netip.PrefixFrom(fbAddr, 112).Masked()
		}
		prefixes = append(prefixes, chosenPrefix)
	default:
		return "", "", fmt.Errorf("no ServiceCIDR or fallback cluster IP available to select static test address")
	}

	var usableAddr netip.Addr
	var ok bool
	if chosenPrefix.Addr().Is4() {
		usableAddr, ok = pickIPv4FromPrefix(chosenPrefix, used)
	} else {
		usableAddr, ok = pickIPv6FromPrefix(chosenPrefix, used)
	}
	if !ok {
		return "", "", fmt.Errorf("no free static IP found in ServiceCIDR %s", chosenPrefix)
	}

	unusableAddr := pickUnusableOutside(usableAddr.Is6(), prefixes)
	return usableAddr.String(), unusableAddr.String(), nil
}

func pickIPv4FromPrefix(prefix netip.Prefix, used map[netip.Addr]struct{}) (netip.Addr, bool) {
	bits := prefix.Bits()
	if bits >= 31 {
		return netip.Addr{}, false
	}
	base := prefix.Masked().Addr().As4()
	netU32 := binary.BigEndian.Uint32(base[:])
	hostBits := 32 - bits
	var bcastU32 uint32
	if hostBits == 32 {
		bcastU32 = ^uint32(0)
	} else {
		bcastU32 = netU32 | ((uint32(1) << hostBits) - 1)
	}

	firstHost := netU32 + 1
	if bcastU32-netU32 > 2 {
		firstHost = netU32 + 2 // skip .1 (typically kubernetes.default)
	}
	lastHost := bcastU32 - 1
	if firstHost > lastHost {
		return netip.Addr{}, false
	}

	start := lastHost
	if lastHost-firstHost >= 10 {
		start = lastHost - 9
	}

	for i := uint32(0); i < 200; i++ {
		if start-firstHost < i {
			break
		}
		candU32 := start - i
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], candU32)
		cand := netip.AddrFrom4(b)
		if _, taken := used[cand]; !taken {
			return cand, true
		}
	}
	return netip.Addr{}, false
}

func pickIPv6FromPrefix(prefix netip.Prefix, used map[netip.Addr]struct{}) (netip.Addr, bool) {
	bits := prefix.Bits()
	if bits >= 127 {
		return netip.Addr{}, false
	}
	base := prefix.Masked().Addr().As16()
	hi := binary.BigEndian.Uint64(base[:8])
	lo := binary.BigEndian.Uint64(base[8:])

	hostBits := 128 - bits
	maxOffset := uint64(254)
	if hostBits < 8 {
		maxOffset = (uint64(1) << hostBits) - 1
	}
	if maxOffset < 2 {
		return netip.Addr{}, false
	}
	start := maxOffset
	if maxOffset > 245 {
		start = 245
	}

	for offset := start; offset >= 2; offset-- {
		var b [16]byte
		binary.BigEndian.PutUint64(b[:8], hi)
		binary.BigEndian.PutUint64(b[8:], lo+offset)
		cand := netip.AddrFrom16(b)
		if !prefix.Contains(cand) {
			continue
		}
		if _, taken := used[cand]; !taken {
			return cand, true
		}
	}
	return netip.Addr{}, false
}

func pickUnusableOutside(ipv6 bool, prefixes []netip.Prefix) netip.Addr {
	var candidates []netip.Addr
	if ipv6 {
		candidates = []netip.Addr{
			netip.MustParseAddr("2001:db8:ffff::1"),
			netip.MustParseAddr("2001:db8:fffe::1"),
			netip.MustParseAddr("fdff:ffff:ffff::1"),
		}
	} else {
		candidates = []netip.Addr{
			netip.MustParseAddr("198.51.100.1"),
			netip.MustParseAddr("203.0.113.1"),
			netip.MustParseAddr("192.0.2.1"),
		}
	}
	for _, cand := range candidates {
		inAny := false
		for _, p := range prefixes {
			if p.Contains(cand) {
				inAny = true
				break
			}
		}
		if !inAny {
			return cand
		}
	}
	return candidates[len(candidates)-1]
}
