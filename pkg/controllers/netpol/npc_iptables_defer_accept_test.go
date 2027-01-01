package netpol

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Changing the ID orphans the rule that an earlier version left on the node
func TestDeferredAcceptRulesAreFrozen(t *testing.T) {
	rules, err := deferredAcceptRules()
	require.NoError(t, err)
	assert.Equal(t, `-m comment --comment "KUBE-ROUTER deferred ACCEPT of traffic that complies with network policies - `+
		`TDK3WIFC4NQ2SLRC" -m mark --mark 0x20000/0x20000 -j ACCEPT`, rules["FORWARD"].Spec)
}

func TestDropInlineAccept(t *testing.T) {
	const accept = ` -m comment --comment "rule to explicitly ACCEPT traffic that comply to network policies"` +
		` -m mark --mark 0x20000/0x20000 -j ACCEPT`
	const (
		header    = "*filter\n:KUBE-ROUTER-INPUT - [0:0]\n:KUBE-ROUTER-FORWARD - [0:0]\n:KUBE-ROUTER-OUTPUT - [0:0]\n"
		tail      = `-A KUBE-ROUTER-INPUT -m comment --comment "tail" -j KUBE-NWPLCY-TAIL` + "\nCOMMIT\n"
		lookalike = `-A KUBE-ROUTER-FORWARD -m comment --comment "accept netpol-ok"` +
			` -m mark --mark 0x20000/0x20000 -j ACCEPT` + "\n"
		foreign = "-A FORWARD" + accept + "\n"
	)
	tests := []struct {
		name, table, want string
	}{
		{"absent", header + tail, header + tail},
		{"each chain", header + "-A KUBE-ROUTER-INPUT" + accept + "\n-A KUBE-ROUTER-FORWARD" + accept +
			"\n-A KUBE-ROUTER-OUTPUT" + accept + "\n" + tail, header + tail},
		{"appended with a trailing space", header + "-A KUBE-ROUTER-OUTPUT" + accept + " \n" + tail, header + tail},
		{"another comment stays", header + lookalike + tail, header + lookalike + tail},
		{"built-in chain stays", header + foreign + tail, header + foreign + tail},
		{"empty", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			table := bytes.NewBufferString(tt.table)
			dropInlineAccept(table)
			assert.Equal(t, tt.want, table.String())
		})
	}
}
