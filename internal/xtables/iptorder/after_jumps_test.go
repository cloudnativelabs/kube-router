package iptorder

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	acceptRule  = `-A FORWARD -m comment --comment "accept - AAAAAAAAAAAAAAAA" -j ACCEPT`
	otherIDRule = `-A FORWARD -m comment --comment "accept - BBBBBBBBBBBBBBBB" -j ACCEPT`
	jumpRule    = `-A FORWARD -m comment --comment "our jump" -j KUBE-OURS`
	svcJump     = `-A FORWARD -m comment --comment "kubernetes service portals" -j KUBE-SERVICES`
	dropRule    = `-A FORWARD -j DROP`
	hostRule    = `-A FORWARD -s 10.0.0.0/8 -j ACCEPT`
)

func testAfterJumps() AfterJumps {
	return AfterJumps{
		Table:  "filter",
		Prefix: "KUBE-",
		Rules: map[string]Rule{"FORWARD": {Spec: strings.TrimPrefix(acceptRule, "-A FORWARD "),
			ID: ` --comment "accept - AAAAAAAAAAAAAAAA" `}},
		Required: map[string]string{"FORWARD": "KUBE-OURS"},
	}
}

func TestAfterJumpsPayload(t *testing.T) {
	del := strings.Replace(acceptRule, "-A", "-D", 1)
	insert := func(position string) string {
		return strings.Replace(acceptRule, "-A FORWARD", "-I FORWARD "+position, 1)
	}
	tests := []struct {
		name  string
		saved []string
		want  []string
	}{
		{"our jump only", []string{"-P FORWARD ACCEPT", jumpRule}, []string{insert("2")}},
		{"after the last KUBE jump", []string{"-P FORWARD ACCEPT", jumpRule, svcJump, dropRule}, []string{insert("3")}},
		{"ours before the last KUBE jump", []string{jumpRule, acceptRule, svcJump, dropRule}, []string{del, insert("3")}},
		{"ours after a host rule", []string{jumpRule, svcJump, dropRule, acceptRule}, []string{del, insert("3")}},
		{"ours is not counted", []string{hostRule, acceptRule, jumpRule, svcJump}, []string{del, insert("4")}},
		{"ours already in place", []string{jumpRule, svcJump, acceptRule, dropRule}, nil},
		{"two copies", []string{jumpRule, svcJump, acceptRule, acceptRule, dropRule}, []string{del, del, insert("3")}},
		{"another id is not ours", []string{jumpRule, otherIDRule, svcJump, dropRule}, []string{insert("4")}},
		{"KUBE jump not last", []string{jumpRule, hostRule, svcJump, hostRule, dropRule}, []string{insert("4")}},
		{"KUBE chains in the middle", []string{hostRule, svcJump, dropRule, jumpRule, dropRule}, []string{insert("5")}},
		{"-j in a comment", []string{jumpRule,
			`-A FORWARD -m comment --comment "not -j KUBE-SERVICES" -j ACCEPT`}, []string{insert("2")}},
		{"escaped quote in a comment", []string{jumpRule,
			`-A FORWARD -m comment --comment "say \"hi\" -j KUBE-X" -j ACCEPT`}, []string{insert("2")}},
		{"unquoted comment word", []string{jumpRule, `-A FORWARD -m comment --comment word -j KUBE-FIREWALL`, dropRule},
			[]string{insert("3")}},
		{"goto", []string{jumpRule, `-A FORWARD -g KUBE-X`, dropRule}, []string{insert("3")}},
		{"KUBE as a substring of the target", []string{jumpRule, `-A FORWARD -j NOT-KUBE-X`}, []string{insert("2")}},
		{"KUBE as an interface name", []string{jumpRule, `-A FORWARD -i KUBE-IF -j ACCEPT`}, []string{insert("2")}},
		{"other chains don't count", []string{"-A INPUT -j KUBE-X", "-A FORWARD-2 -j KUBE-X", jumpRule, dropRule,
			"-A OUTPUT -j KUBE-X"}, []string{insert("2")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := ""
			if tt.want != nil {
				want = "*filter\n" + strings.Join(tt.want, "\n") + "\nCOMMIT\n"
			}
			payload, err := testAfterJumps().payload(strings.Join(tt.saved, "\n"))
			require.NoError(t, err)
			assert.Equal(t, want, payload)
		})
	}

	_, err := testAfterJumps().payload(strings.Join([]string{hostRule, svcJump, dropRule}, "\n"))
	require.Error(t, err, "there is nothing to place the rule after without our own jump")
}

// fakeLister returns the chain as it's after each write
type fakeLister struct {
	lists [][]string
	err   error
}

func (f *fakeLister) List(_, _ string) ([]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	rules := f.lists[0]
	f.lists = f.lists[1:]
	return rules, nil
}

func TestAfterJumpsEnsure(t *testing.T) {
	placed, misplaced := []string{jumpRule, acceptRule, dropRule}, []string{jumpRule, dropRule, acceptRule}
	tests := []struct {
		name     string
		saved    []string
		lister   *fakeLister
		failures int
		writes   int
		wantErr  []string
	}{
		{"in place in the saved table", placed, &fakeLister{}, 0, 0, nil},
		{"one write", misplaced, &fakeLister{lists: [][]string{placed}}, 0, 1, nil},
		{"another program moves it once", misplaced, &fakeLister{lists: [][]string{misplaced, placed}}, 0, 2, nil},
		{"the first write fails", misplaced, &fakeLister{lists: [][]string{misplaced, placed}}, 1, 2, nil},
		{"never in place", misplaced, &fakeLister{lists: [][]string{misplaced, misplaced}}, 0, 2,
			[]string{"still not in place after 2 writes"}},
		{"both writes fail", misplaced, &fakeLister{lists: [][]string{misplaced, misplaced}}, 2, 2,
			[]string{"still not in place after 2 writes", errTest.Error()}},
		{"list fails", misplaced, &fakeLister{err: errTest}, 0, 1, []string{"FORWARD", errTest.Error()}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			restorer := &fakeRestorer{failures: tt.failures}
			err := testAfterJumps().Ensure(strings.Join(tt.saved, "\n"), tt.lister, restorer)
			if tt.wantErr == nil {
				require.NoError(t, err)
			}
			for _, want := range tt.wantErr {
				require.ErrorContains(t, err, want)
			}
			assert.Len(t, restorer.payloads, tt.writes)
			assert.Empty(t, tt.lister.lists, "every write should be read back once")
		})
	}
}
