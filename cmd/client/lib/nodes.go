package lib

import (
	"fmt"
	"strings"

	adminnodes "github.com/fil-forge/hilt/pkg/commands/admin/provider/nodes"
	"github.com/fil-forge/ucantone/did"
	"github.com/spf13/cobra"
)

// NodesUsage describes the node arguments [ParseNodes] takes and the --level
// flag, for a command's long help.
const NodesUsage = "A node may be followed by = and its failure domain path, widest first, " +
	"with / between the entries: did:web:piri.example=us-east/site-1/enc-2/disk-7. " +
	"--level names the entry stripes are spread across, counting from 0, so 2 is " +
	"the enclosure. With --level every node needs a path that reaches it."

// AddLevelFlag adds the --level flag [Level] reads.
func AddLevelFlag(cmd *cobra.Command) {
	cmd.Flags().Uint64("level", 0, "index of the path entry stripes are spread across")
}

// Level returns the --level flag's value, or nil when it was not given.
func Level(cmd *cobra.Command) (*uint64, error) {
	if !cmd.Flags().Changed("level") {
		return nil, nil
	}
	l, err := cmd.Flags().GetUint64("level")
	if err != nil {
		return nil, err
	}
	return &l, nil
}

// ParseNodes parses storage nodes from CLI arguments. Each is a node DID,
// optionally followed by = and the node's failure domain path with / between
// its entries. It returns the nodes in order and the paths of those given one.
func ParseNodes(args []string) ([]did.DID, []adminnodes.NodePath, error) {
	nodes := make([]did.DID, 0, len(args))
	var paths []adminnodes.NodePath
	for _, a := range args {
		nodeStr, pathStr, hasPath := strings.Cut(a, "=")
		n, err := did.Parse(nodeStr)
		if err != nil {
			return nil, nil, fmt.Errorf("parsing node DID %q: %w", nodeStr, err)
		}
		nodes = append(nodes, n)
		if !hasPath {
			continue
		}
		path := strings.Split(pathStr, "/")
		for _, entry := range path {
			if entry == "" {
				return nil, nil, fmt.Errorf("path %q of node %s has an empty entry", pathStr, n)
			}
		}
		paths = append(paths, adminnodes.NodePath{Node: n, Path: path})
	}
	return nodes, paths, nil
}
