package technitium

import "errors"

// This file is written by hand, beside the generated ones: how a server stands in a cluster, and what joining one needs.

// The roles a node has in a cluster, and the states one node sees another in.
const (
	NodePrimary   = "Primary"
	NodeSecondary = "Secondary"

	// NodeSelf is the node that was asked
	NodeSelf        = "Self"
	NodeConnected   = "Connected"
	NodeUnreachable = "Unreachable"
)

// Self is the node that was asked, nil for a server in no cluster.
func (c *ClusterState) Self() *ClusterStateClusterNodes {
	for i := range c.ClusterNodes {
		if c.ClusterNodes[i].State == NodeSelf {
			return &c.ClusterNodes[i]
		}
	}

	return nil
}

// Primary is the cluster's primary node, nil for a server in no cluster.
func (c *ClusterState) Primary() *ClusterStateClusterNodes {
	for i := range c.ClusterNodes {
		if c.ClusterNodes[i].Type == NodePrimary {
			return &c.ClusterNodes[i]
		}
	}

	return nil
}

// ClusterJoin is what a server needs to join a cluster as a secondary node.
type ClusterJoin struct {
	// Addresses are where the other nodes reach this server
	Addresses []string
	// PrimaryURL is the primary node's console over HTTPS, as its own cluster state gives it: https://ns1.example.com:53443/
	PrimaryURL string
	// PrimaryAddress is the primary's address, for when its name does not resolve from this server yet
	PrimaryAddress string
	// IgnoreCertificateErrors accepts the certificate the primary signed for itself, which is what it has unless it was given a real one
	IgnoreCertificateErrors bool
	// Username and Password are an administrator's on the primary: joining is asked of it as that account, and an API token will not do. TOTP
	// is its one-time code, when it has a second factor
	Username, Password, TOTP string
}

// Options are the join as the server takes it. Its settings, apps, lists and accounts are then written over with the primary's: the token that
// asked stops working, and one of the primary's works in its place.
func (j ClusterJoin) Options() (InitializeAndJoinClusterOptions, error) {
	if len(j.Addresses) == 0 || j.PrimaryURL == "" || j.Username == "" || j.Password == "" {
		return InitializeAndJoinClusterOptions{}, errors.New("admin/cluster/initJoin: joining needs this server's address, the primary's url, and an administrator's name and password on the primary")
	}
	out := InitializeAndJoinClusterOptions{SecondaryNodeIpAddresses: j.Addresses, PrimaryNodeUrl: j.PrimaryURL, PrimaryNodeIpAddress: j.PrimaryAddress, PrimaryNodeUsername: j.Username, PrimaryNodePassword: j.Password, PrimaryNodeTotp: j.TOTP}
	if j.IgnoreCertificateErrors {
		out.IgnoreCertificateErrors = new(true)
	}

	return out, nil
}
