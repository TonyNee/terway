package netkit

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAgentConfiguration(t *testing.T) {
	for _, test := range []struct {
		response string
		want     Margins
		valid    bool
	}{
		{`{"status":{"datapathMode":"netkit","deviceHeadroom":80,"deviceTailroom":16}}`, Margins{80, 16}, true},
		{`{"status":{"datapathMode":"netkit"}}`, Margins{}, true},
		{`{"status":{"datapathMode":"veth"}}`, Margins{}, false},
		{`{"status":{"datapathMode":"netkit-l2"}}`, Margins{}, false},
		{`{"status":{"datapathMode":"netkit","deviceHeadroom":-1}}`, Margins{}, false},
		{`{"status":{"datapathMode":"netkit","deviceTailroom":65536}}`, Margins{}, false},
		{`{}`, Margins{}, false}, {`invalid`, Margins{}, false},
	} {
		got, err := decodeMargins(strings.NewReader(test.response))
		if test.valid {
			require.NoError(t, err)
			require.Equal(t, test.want, got)
		} else {
			require.Error(t, err)
		}
	}
}
