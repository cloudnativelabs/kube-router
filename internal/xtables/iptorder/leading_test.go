package iptorder

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coreos/go-iptables/iptables"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var errTest = errors.New("test error")

// fakeRestorer records what it's given, after failing the first failures calls
type fakeRestorer struct {
	failures int
	tables   []string
	payloads []string
}

func (f *fakeRestorer) Restore(table string, data []byte) error {
	f.tables = append(f.tables, table)
	f.payloads = append(f.payloads, string(data))
	if len(f.payloads) <= f.failures {
		return errTest
	}
	return nil
}

const (
	jumpSpec   = `-m comment --comment "our jump - 5XBNZ5WWLBMXEDTA" -j OURS`
	firstSpec  = `-m comment --comment "first - AAAAAAAAAAAAAAAA" -j RETURN`
	secondSpec = `-m comment --comment "second - BBBBBBBBBBBBBBBB" -j RETURN`

	inPlace = `*filter
:FORWARD ACCEPT [0:0]
:OURS - [0:0]
-A FORWARD ` + jumpSpec + `
-A FORWARD -j THEIRS
-A OURS ` + firstSpec + `
-A OURS ` + secondSpec + `
-A OURS -j DROP
COMMIT
`
)

func testLeading() Leading {
	return Leading{Table: "filter", Chains: []string{"OURS"}, Rules: map[string][]Rule{
		"FORWARD": {{Spec: jumpSpec, ID: ` --comment "our jump - 5XBNZ5WWLBMXEDTA" `}},
		"OURS": {
			{Spec: firstSpec, ID: ` --comment "first - AAAAAAAAAAAAAAAA" `},
			{Spec: secondSpec, ID: ` --comment "second - BBBBBBBBBBBBBBBB" `},
		},
	}}
}

func TestNewRule(t *testing.T) {
	spec := []string{"-m", "comment", "--comment", "kube-router netpol", "-j", "KUBE-ROUTER-FORWARD"}
	rule, err := NewRule("FORWARD", spec...)
	require.NoError(t, err)
	// This ID is on live nodes, so it can't change
	assert.Equal(t, `-m comment --comment "kube-router netpol - TEMCG2JMHZYE7H7T" -j KUBE-ROUTER-FORWARD`, rule.Spec)
	assert.Equal(t, ` --comment "kube-router netpol - TEMCG2JMHZYE7H7T" `, rule.ID)
	assert.Equal(t, "kube-router netpol", spec[3], "the caller's ruleSpec shouldn't change")
	input, err := NewRule("INPUT", spec...)
	require.NoError(t, err)
	assert.NotEqual(t, rule.ID, input.ID, "the chain is a part of the ID")
}

func TestNewRuleInvalidComment(t *testing.T) {
	for name, spec := range map[string][]string{
		"missing flag":     {"-j", "RETURN"},
		"missing argument": {"-m", "comment", "--comment"},
	} {
		t.Run(name, func(t *testing.T) {
			rule, err := NewRule("FORWARD", spec...)
			require.ErrorContains(t, err, "--comment")
			assert.ErrorContains(t, err, "FORWARD")
			assert.Equal(t, Rule{}, rule)
		})
	}
}

func TestLeadingEnsure(t *testing.T) {
	const theirs = "-A FORWARD -j THEIRS\n"
	replace := func(oldnew ...string) string { return strings.NewReplacer(oldnew...).Replace(inPlace) }
	tests := []struct {
		name  string
		saved string
		want  []string
	}{
		{name: "everything in place", saved: inPlace},
		{
			name:  "listed by iptables -S",
			saved: replace("*filter\n", "", ":FORWARD ACCEPT [0:0]", "-P FORWARD ACCEPT", ":OURS - [0:0]", "-N OURS"),
		},
		{
			name:  "another rule in front",
			saved: replace("-A FORWARD "+jumpSpec+"\n"+theirs, theirs+"-A FORWARD "+jumpSpec+"\n"),
			want:  []string{"-D FORWARD " + jumpSpec, "-I FORWARD " + jumpSpec},
		},
		{
			name:  "second copy",
			saved: replace(theirs, theirs+"-A FORWARD "+jumpSpec+"\n"),
			want:  []string{"-D FORWARD " + jumpSpec, "-D FORWARD " + jumpSpec, "-I FORWARD " + jumpSpec},
		},
		{
			name:  "missing",
			saved: replace("-A FORWARD "+jumpSpec+"\n", ""),
			want:  []string{"-I FORWARD " + jumpSpec},
		},
		{
			name:  "different rule with our ID",
			saved: replace(theirs, "-A FORWARD -i eth0 "+jumpSpec+"\n"),
			want:  []string{"-D FORWARD " + jumpSpec, "-D FORWARD -i eth0 " + jumpSpec, "-I FORWARD " + jumpSpec},
		},
		{
			name:  "wrong order",
			saved: replace(firstSpec, secondSpec, secondSpec, firstSpec),
			want: []string{"-D OURS " + secondSpec, "-D OURS " + firstSpec, "-I OURS " + secondSpec,
				"-I OURS " + firstSpec},
		},
		{
			name:  "one of two missing",
			saved: replace("-A OURS "+firstSpec+"\n", ""),
			want:  []string{"-D OURS " + secondSpec, "-I OURS " + secondSpec, "-I OURS " + firstSpec},
		},
		{
			name:  "empty table",
			saved: "",
			want: []string{":OURS - [0:0]", "-I FORWARD " + jumpSpec, "-I OURS " + secondSpec,
				"-I OURS " + firstSpec},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			restorer := &fakeRestorer{}
			changed, err := testLeading().Ensure(func() (string, error) { return tt.saved, nil }, restorer)
			require.NoError(t, err)
			assert.Equal(t, len(tt.want) > 0, changed)
			if len(tt.want) == 0 {
				assert.Empty(t, restorer.payloads)
				return
			}
			assert.Equal(t, []string{"*filter\n" + strings.Join(tt.want, "\n") + "\nCOMMIT\n"}, restorer.payloads)
			assert.Equal(t, []string{"filter"}, restorer.tables)
		})
	}
}

func TestLeadingEnsureRetries(t *testing.T) {
	displaced := strings.Replace(inPlace, "-A FORWARD "+jumpSpec+"\n", "", 1)
	tests := []struct {
		name                          string
		readFailures, restoreFailures int
		// fixedAfter is after how many reads another writer has put our rule back, 0 is never
		fixedAfter              int
		wantReads, wantRestores int
		wantChanged, wantErr    bool
	}{
		{name: "restore works on the last attempt", restoreFailures: 2, wantReads: 3, wantRestores: 3, wantChanged: true},
		{name: "restore keeps failing", restoreFailures: 3, wantReads: 3, wantRestores: 3, wantErr: true},
		{name: "read works on the last attempt", readFailures: 2, wantReads: 3, wantRestores: 1, wantChanged: true},
		{name: "read keeps failing", readFailures: 3, wantReads: 3, wantErr: true},
		{name: "each attempt reads again", restoreFailures: 1, fixedAfter: 1, wantReads: 2, wantRestores: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			restorer := &fakeRestorer{failures: tt.restoreFailures}
			reads := 0
			changed, err := testLeading().Ensure(func() (string, error) {
				reads++
				if reads <= tt.readFailures {
					return "", errTest
				}
				if tt.fixedAfter > 0 && reads > tt.fixedAfter {
					return inPlace, nil
				}
				return displaced, nil
			}, restorer)
			if tt.wantErr {
				require.ErrorIs(t, err, errTest)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tt.wantChanged, changed)
			assert.Equal(t, tt.wantReads, reads, "reads")
			assert.Len(t, restorer.payloads, tt.wantRestores, "restores")
		})
	}
}

// TestLeadingList uses a stub binary, because we depend on how go-iptables classifies what iptables prints
func TestLeadingList(t *testing.T) {
	stub := filepath.Join(t.TempDir(), "iptables")
	require.NoError(t, os.WriteFile(stub, []byte(`#!/bin/sh
case "$*" in
*--version*) echo "iptables v1.8.13 (nf_tables)" ;;
*"-S FORWARD"*) echo "-P FORWARD ACCEPT"; echo "-A FORWARD -j THEIRS" ;;
*"-S MISSING"*) echo "iptables: No chain/target/match by that name." >&2; exit 1 ;;
*) echo "iptables v1.8.13 (nf_tables): chain is incompatible, use 'nft' tool." >&2; exit 1 ;;
esac
`), 0o755))
	ipt, err := iptables.New(iptables.Path(stub))
	require.NoError(t, err)

	l := Leading{Table: "filter", Chains: []string{"MISSING"}, Rules: map[string][]Rule{"FORWARD": {}, "MISSING": {}}}
	listed, err := l.List(ipt)
	require.NoError(t, err, "a chain that doesn't exist yet isn't an error")
	assert.Equal(t, "-P FORWARD ACCEPT\n-A FORWARD -j THEIRS", listed)

	l.Chains = []string{"UNREADABLE"}
	_, err = l.List(ipt)
	require.ErrorContains(t, err, "UNREADABLE", "iptables exits with 1 for this too, but the chain does exist")
}
