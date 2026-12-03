package utils

import "github.com/vishvananda/netlink"

// IsDefaultRoute accepts both the old nil destination and the explicit zero
// prefix returned by upstream netlink. A zero address with a nonzero prefix is
// an ordinary route and must not be confused with the default route.
func IsDefaultRoute(route netlink.Route) bool {
	if route.Dst == nil {
		return true
	}
	ones, bits := route.Dst.Mask.Size()
	return ones == 0 && (bits == 32 || bits == 128) && route.Dst.IP.IsUnspecified()
}
