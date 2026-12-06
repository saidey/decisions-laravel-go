package decisions

// Deploy returns the deployment identifier used to group schedule inventories.
func (c *Client) Deploy() string { return c.cfg.Deploy }
