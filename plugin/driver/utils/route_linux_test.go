package utils

import (
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"net"
	"testing"
)

func TestIsDefaultRoute(t *testing.T) {
	require.True(t, IsDefaultRoute(netlink.Route{}))
	for _, test := range []struct {
		cidr string
		want bool
	}{
		{"0.0.0.0/0", true}, {"::/0", true}, {"0.0.0.0/32", false}, {"::/128", false},
		{"192.0.2.0/24", false}, {"2001:db8::/64", false},
	} {
		_, dst, err := net.ParseCIDR(test.cidr)
		require.NoError(t, err)
		require.Equal(t, test.want, IsDefaultRoute(netlink.Route{Dst: dst}), test.cidr)
	}
}
