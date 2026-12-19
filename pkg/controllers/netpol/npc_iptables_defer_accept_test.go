package netpol

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecorateRuleSpecKeepsIDs(t *testing.T) {
	spec, commentIndex, err := decorateRuleSpec("FORWARD",
		[]string{"-m", "comment", "--comment", "kube-router netpol", "-j", "KUBE-ROUTER-FORWARD"})
	require.NoError(t, err)
	// the id of a rule that #2264 already writes on nodes; changing it would move every positioned rule
	assert.Equal(t, "kube-router netpol - TEMCG2JMHZYE7H7T", spec[commentIndex])
}

func TestDeferAcceptLayout(t *testing.T) {
	ours := deferAcceptLine("FORWARD")
	const (
		krf   = `-A FORWARD -m comment --comment "kube-router netpol" -j KUBE-ROUTER-FORWARD`
		svc   = `-A FORWARD -m comment --comment "kubernetes service portals" -j KUBE-SERVICES`
		drop  = `-A FORWARD -j DROP`
		other = `-A FORWARD -s 10.0.0.0/8 -j ACCEPT`
		mark  = ` -m mark --mark 0x20000/0x20000 -j ACCEPT`
	)
	otherID := `-A FORWARD -m comment --comment "` + deferAcceptComment + ` - 4C7KQDPE3QOWT6HE"` + mark
	otherPredicate := strings.Replace(ours, "-A FORWARD ", "-A FORWARD -p udp ", 1)
	tests := []struct {
		name          string
		listing       []string
		slot, current int
		wantErr       bool
	}{
		{"no router jump", []string{"-P FORWARD ACCEPT", other, svc, drop}, 0, 0, true},
		{"router jump only", []string{"-P FORWARD ACCEPT", krf}, 2, 0, false},
		{"after the last KUBE jump", []string{"-P FORWARD ACCEPT", krf, svc, drop}, 3, 0, false},
		{"ours before the last KUBE jump", []string{krf, ours, svc, drop}, 3, 2, false},
		{"ours is not counted", []string{other, ours, krf, svc}, 4, 2, false},
		{"ours already in place", []string{krf, svc, ours, drop}, 3, 3, false},
		{"ours with a trailing space", []string{krf, svc, ours + " ", drop}, 3, 3, false},
		{"two copies", []string{krf, svc, ours, ours, drop}, 3, 0, false},
		{"another chain's copy", []string{krf, svc, deferAcceptLine("INPUT"), drop}, 3, 0, false},
		{"another id is foreign", []string{krf, otherID, svc, drop}, 4, 0, false},
		{"our id with another predicate", []string{krf, svc, otherPredicate, drop}, 0, 0, true},
		{"KUBE jump not last", []string{krf, other, svc, other, drop}, 4, 0, false},
		{"KUBE chains in the middle", []string{other, svc, drop, krf, drop}, 5, 0, false},
		{"-j in a comment of a foreign rule", []string{krf,
			`-A FORWARD -m comment --comment "not -j KUBE-SERVICES" -j ACCEPT`}, 2, 0, false},
		{"escaped quote in a comment", []string{krf,
			`-A FORWARD -m comment --comment "say \"hi\" -j KUBE-X" -j ACCEPT`}, 2, 0, false},
		{"unquoted comment word", []string{krf, `-A FORWARD -m comment --comment word -j KUBE-FIREWALL`, drop},
			3, 0, false},
		{"KUBE as a substring of the target", []string{krf, `-A FORWARD -j NOT-KUBE-X`, drop}, 2, 0, false},
		{"KUBE as an interface name", []string{krf, `-A FORWARD -i KUBE-IF -j ACCEPT`}, 2, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			slot, current, err := deferAcceptLayout("FORWARD", tt.listing)
			if tt.wantErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, []int{tt.slot, tt.current}, []int{slot, current})
		})
	}
}

func TestDeferAcceptLine(t *testing.T) {
	line := deferAcceptLine("FORWARD")
	assert.Regexp(t, `^-A FORWARD -m comment --comment "`+deferAcceptComment+` - [A-Z2-7]{16}"`+
		` -m mark --mark 0x20000/0x20000 -j ACCEPT$`, line)
	assert.Contains(t, line, "KUBE-ROUTER")
	assert.Empty(t, jumpTarget(strings.Replace(line, " -j ACCEPT", "", 1)), "the comment must not read as a jump")
	assert.NotEqual(t, line, deferAcceptLine("INPUT"))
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
