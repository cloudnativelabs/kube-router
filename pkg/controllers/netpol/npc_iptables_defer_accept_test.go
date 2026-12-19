package netpol

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDeferAcceptPosition(t *testing.T) {
	const (
		ours  = `-A FORWARD -m comment --comment "` + deferAcceptComment + ` - 4C7KQDPE3QOWT6HE" -m mark --mark 0x20000/0x20000 -j ACCEPT`
		krf   = `-A FORWARD -m comment --comment "kube-router netpol" -j KUBE-ROUTER-FORWARD`
		svc   = `-A FORWARD -m comment --comment "kubernetes service portals" -j KUBE-SERVICES`
		drop  = `-A FORWARD -j DROP`
		other = `-A FORWARD -s 10.0.0.0/8 -j ACCEPT`
	)
	tests := []struct {
		name    string
		listing []string
		want    int
	}{
		{"empty chain", nil, 1},
		{"policy line only", []string{"-P FORWARD ACCEPT"}, 1},
		{"no KUBE jump", []string{"-P FORWARD ACCEPT", other, drop}, 1},
		{"after the last KUBE jump", []string{"-P FORWARD ACCEPT", krf, svc, drop}, 3},
		{"ours before the last KUBE jump", []string{krf, ours, svc, drop}, 3},
		{"ours is not counted", []string{other, ours, krf, svc}, 4},
		{"ours already in place", []string{krf, svc, ours, drop}, 3},
		{"KUBE jump not last", []string{krf, other, svc, other, drop}, 4},
		{"KUBE chains in the middle", []string{other, svc, drop, krf, drop}, 5},
		{"-j in a comment of a foreign rule", []string{krf,
			`-A FORWARD -m comment --comment "not -j KUBE-SERVICES" -j ACCEPT`}, 2},
		{"escaped quote in a comment", []string{krf,
			`-A FORWARD -m comment --comment "say \"hi\" -j KUBE-X" -j ACCEPT`}, 2},
		{"unquoted comment word", []string{`-A FORWARD -m comment --comment word -j KUBE-FIREWALL`, drop}, 2},
		{"KUBE as a substring of the target", []string{`-A FORWARD -j NOT-KUBE-X`, drop}, 1},
		{"KUBE as an interface name", []string{`-A FORWARD -i KUBE-IF -j ACCEPT`}, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, deferAcceptPosition(tt.listing))
		})
	}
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
