package lib

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseNodes(t *testing.T) {
	const a, b = "did:web:a.example.com", "did:web:b.example.com"

	nodes, paths, err := ParseNodes([]string{a, b + "=us-east/site-1/enc-2/disk-7"})
	require.NoError(t, err)
	require.Len(t, nodes, 2)
	require.Equal(t, a, nodes[0].String())
	require.Equal(t, b, nodes[1].String())
	require.Len(t, paths, 1)
	require.Equal(t, b, paths[0].Node.String())
	require.Equal(t, []string{"us-east", "site-1", "enc-2", "disk-7"}, paths[0].Path)

	nodes, paths, err = ParseNodes(nil)
	require.NoError(t, err)
	require.Empty(t, nodes)
	require.Empty(t, paths)

	for _, bad := range []string{"not-a-did", a + "=", a + "=us-east//enc-2", a + "=us-east/"} {
		_, _, err := ParseNodes([]string{bad})
		require.Error(t, err, bad)
	}
}
