package nodes

import "github.com/fil-forge/ucantone/did"

// SetArguments are the arguments to the /admin/provider/nodes/set command: the
// regional provider's DID and the complete set of storage nodes it operates.
type SetArguments struct {
	Provider did.DID `cborgen:"provider" dagjsongen:"provider"`
	// Nodes replaces the candidates of the provider's routing policy and MUST be
	// non-empty.
	Nodes []did.DID `cborgen:"nodes" dagjsongen:"nodes"`
	// Paths gives the failure domain path of the nodes that have one. Every
	// path names a node in Nodes, and no node has two.
	Paths []NodePath `cborgen:"paths,omitempty" dagjsongen:"paths,omitempty"`
	// Level is the index into each path of the failure domain that stripes are
	// spread across: 2 for the enclosure. With a level, every node needs a path
	// that reaches it. Absent for a provider that stores no stripes.
	Level *uint64 `cborgen:"level,omitempty" dagjsongen:"level,omitempty"`
}

// NodePath is where a storage node is in the failure domains.
type NodePath struct {
	Node did.DID `cborgen:"node" dagjsongen:"node"`
	// Path names the node's failure domains, widest first: region, site,
	// enclosure, disk.
	Path []string `cborgen:"path" dagjsongen:"path"`
}
