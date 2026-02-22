package matcher

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"tailscale.com/tailcfg"
)

func TestMatchFromFilterRuleWithCapGrant(t *testing.T) {
	t.Run("capgrant-dests-are-extracted", func(t *testing.T) {
		rule := tailcfg.FilterRule{
			SrcIPs: []string{"100.64.0.1/32"},
			CapGrant: []tailcfg.CapGrant{
				{
					Dsts:   []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")},
					CapMap: tailcfg.PeerCapMap{tailcfg.PeerCapabilityRelay: nil},
				},
			},
		}

		match := MatchFromFilterRule(rule)

		srcAddr := netip.MustParseAddr("100.64.0.1")
		dstAddr := netip.MustParseAddr("100.64.0.2")
		otherAddr := netip.MustParseAddr("100.64.0.99")

		assert.True(t, match.SrcsContainsIPs(srcAddr))
		assert.True(t, match.DestsContainsIP(dstAddr))
		assert.False(t, match.DestsContainsIP(otherAddr))
	})

	t.Run("combined-dstports-and-capgrant-dests", func(t *testing.T) {
		// A filter rule can't have both in practice, but test that
		// MatchFromFilterRule handles both fields correctly
		rule := tailcfg.FilterRule{
			SrcIPs: []string{"100.64.0.1/32"},
			DstPorts: []tailcfg.NetPortRange{
				{IP: "100.64.0.3/32", Ports: tailcfg.PortRange{First: 80, Last: 80}},
			},
			CapGrant: []tailcfg.CapGrant{
				{
					Dsts:   []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")},
					CapMap: tailcfg.PeerCapMap{tailcfg.PeerCapabilityRelay: nil},
				},
			},
		}

		match := MatchFromFilterRule(rule)

		// Both destinations should be present
		assert.True(t, match.DestsContainsIP(netip.MustParseAddr("100.64.0.2")))
		assert.True(t, match.DestsContainsIP(netip.MustParseAddr("100.64.0.3")))
		assert.False(t, match.DestsContainsIP(netip.MustParseAddr("100.64.0.99")))
	})

	t.Run("multiple-capgrant-entries", func(t *testing.T) {
		rule := tailcfg.FilterRule{
			SrcIPs: []string{"100.64.0.1/32"},
			CapGrant: []tailcfg.CapGrant{
				{
					Dsts:   []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")},
					CapMap: tailcfg.PeerCapMap{tailcfg.PeerCapabilityRelay: nil},
				},
				{
					Dsts:   []netip.Prefix{netip.MustParsePrefix("100.64.0.3/32")},
					CapMap: tailcfg.PeerCapMap{tailcfg.PeerCapabilityRelayTarget: nil},
				},
			},
		}

		match := MatchFromFilterRule(rule)

		assert.True(t, match.DestsContainsIP(netip.MustParseAddr("100.64.0.2")))
		assert.True(t, match.DestsContainsIP(netip.MustParseAddr("100.64.0.3")))
	})

	t.Run("no-capgrant-rule-unchanged", func(t *testing.T) {
		rule := tailcfg.FilterRule{
			SrcIPs: []string{"100.64.0.1/32"},
			DstPorts: []tailcfg.NetPortRange{
				{IP: "100.64.0.2/32", Ports: tailcfg.PortRange{First: 80, Last: 80}},
			},
		}

		match := MatchFromFilterRule(rule)

		assert.True(t, match.SrcsContainsIPs(netip.MustParseAddr("100.64.0.1")))
		assert.True(t, match.DestsContainsIP(netip.MustParseAddr("100.64.0.2")))
	})
}
