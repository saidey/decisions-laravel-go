package decisions

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"net/url"
)

// Active reports whether the client can capture events.
func (c *Client) Active() bool { return c != nil && c.cfg.Enabled && c.cfg.Token != "" }

// InventoryScope identifies the destination and deployment without exposing the token.
func (c *Client) InventoryScope() string {
	if c == nil {
		return ""
	}
	u, _ := url.Parse(c.cfg.URL)
	host := ""
	if u != nil {
		host = u.Host
	}
	mac := hmac.New(sha256.New, []byte("decisions-inventory-scope"))
	mac.Write([]byte(c.cfg.Token))
	h := sha256.New()
	for _, part := range [][]byte{[]byte(host), mac.Sum(nil), []byte(c.cfg.Environment), []byte(c.cfg.Deploy)} {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(part)))
		h.Write(size[:])
		h.Write(part)
	}
	return hex.EncodeToString(h.Sum(nil))
}
