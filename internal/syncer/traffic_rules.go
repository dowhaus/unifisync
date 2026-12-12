package syncer

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/dowhaus/unifisync/internal/config"
	"github.com/filipowm/go-unifi/v2/unifi"
)

type unifiTrafficRule struct {
	ID             string                   `json:"_id,omitempty"`
	Description    string                   `json:"description"`
	Enabled        bool                     `json:"enabled"`
	Action         string                   `json:"action"`
	MatchingTarget string                   `json:"matching_target"`
	TargetDevices  []unifiTrafficRuleTarget `json:"target_devices"`
	BandwidthLimit *unifiBandwidthLimit     `json:"bandwidth_limit,omitempty"`
	Schedule       unifiTrafficRuleSchedule `json:"schedule"`
}

type unifiTrafficRuleTarget struct {
	Type      string `json:"type"`
	NetworkID string `json:"network_id,omitempty"`
	ClientMAC string `json:"client_mac,omitempty"`
}

type unifiBandwidthLimit struct {
	Enabled           bool `json:"enabled"`
	DownloadLimitKbps int  `json:"download_limit_kbps,omitempty"`
	UploadLimitKbps   int  `json:"upload_limit_kbps,omitempty"`
}

type unifiTrafficRuleSchedule struct {
	Mode string `json:"mode"`
}

func (s *Syncer) trafficRulesPath() string {
	return fmt.Sprintf("%s/site/%s/trafficrules", unifi.NewStyleAPI.ApiV2Path, s.cfg.Site)
}

func (s *Syncer) trafficRuleSpec(st *controllerState) resourceSpec[config.TrafficRule, unifiTrafficRule] {
	return resourceSpec[config.TrafficRule, unifiTrafficRule]{
		kind: "traffic_rule",
		list: func(ctx context.Context) ([]unifiTrafficRule, error) {
			var rules []unifiTrafficRule
			if err := s.client.Get(ctx, s.trafficRulesPath(), nil, &rules); err != nil {
				return nil, err
			}
			return rules, nil
		},
		keyCfg:    func(c config.TrafficRule) string { return c.Description },
		keyLive:   func(l unifiTrafficRule) string { return l.Description },
		idLive:    func(l unifiTrafficRule) string { return l.ID },
		isSystem:  func(l unifiTrafficRule) bool { return l.Description == "" },
		canDelete: func(l unifiTrafficRule) bool { return l.ID != "" },
		create: func(ctx context.Context, d *unifiTrafficRule) (*unifiTrafficRule, error) {
			var created unifiTrafficRule
			if err := s.client.Post(ctx, s.trafficRulesPath(), d, &created); err != nil {
				return nil, err
			}
			return &created, nil
		},
		update: func(ctx context.Context, d *unifiTrafficRule) (*unifiTrafficRule, error) {
			var updated unifiTrafficRule
			if err := s.client.Put(ctx, s.trafficRulesPath()+"/"+d.ID, d, &updated); err != nil {
				return nil, err
			}
			return &updated, nil
		},
		delete: func(ctx context.Context, id string) error {
			return s.client.Delete(ctx, s.trafficRulesPath()+"/"+id, struct{}{}, nil)
		},
		addUnmanaged: func(dst *config.Config, l unifiTrafficRule) {
			targets := make([]config.TrafficRuleTarget, 0, len(l.TargetDevices))
			for _, td := range l.TargetDevices {
				t := config.TrafficRuleTarget{
					Type:      td.Type,
					ClientMAC: strings.ToLower(td.ClientMAC),
				}
				if td.NetworkID != "" {
					if name, ok := st.netNameByID[td.NetworkID]; ok {
						t.Network = name
					} else {
						t.Network = td.NetworkID
					}
				}
				targets = append(targets, t)
			}
			var bw *config.BandwidthLimit
			if l.BandwidthLimit != nil {
				bw = &config.BandwidthLimit{
					Enabled:           new(l.BandwidthLimit.Enabled),
					DownloadLimitKbps: intPtrIfNonZero(l.BandwidthLimit.DownloadLimitKbps),
					UploadLimitKbps:   intPtrIfNonZero(l.BandwidthLimit.UploadLimitKbps),
				}
			}
			dst.TrafficRules = append(dst.TrafficRules, config.TrafficRule{
				Description:    l.Description,
				Enabled:        new(l.Enabled),
				Action:         l.Action,
				MatchingTarget: l.MatchingTarget,
				TargetDevices:  targets,
				BandwidthLimit: bw,
			})
		},
		buildNew: func(c config.TrafficRule) (*unifiTrafficRule, error) {
			r := unifiTrafficRule{
				Description:    c.Description,
				Enabled:        true,
				Action:         "ALLOW",
				MatchingTarget: "INTERNET",
				Schedule:       unifiTrafficRuleSchedule{Mode: "ALWAYS"},
			}
			if _, err := applyTrafficRuleConfig(c, &r, st); err != nil {
				return nil, err
			}
			return &r, nil
		},
		apply: func(c config.TrafficRule, l *unifiTrafficRule) ([]string, error) {
			return applyTrafficRuleConfig(c, l, st)
		},
	}
}

func applyTrafficRuleConfig(c config.TrafficRule, l *unifiTrafficRule, st *controllerState) ([]string, error) {
	var diffs []string
	diffPtr(&diffs, "enabled", c.Enabled, &l.Enabled, false)
	diffRequiredString(&diffs, "action", c.Action, &l.Action)
	diffRequiredString(&diffs, "matching_target", c.MatchingTarget, &l.MatchingTarget)

	if c.TargetDevices != nil {
		want := make([]unifiTrafficRuleTarget, 0, len(c.TargetDevices))
		for _, td := range c.TargetDevices {
			t := unifiTrafficRuleTarget{
				Type:      td.Type,
				ClientMAC: strings.ToLower(strings.TrimSpace(td.ClientMAC)),
			}
			if td.Network != "" {
				id, err := resolveID("network", td.Network, st.netIDByName)
				if err != nil {
					return nil, err
				}
				t.NetworkID = id
			}
			want = append(want, t)
		}
		if !slices.Equal(want, l.TargetDevices) {
			diffs = append(diffs, fmt.Sprintf("target_devices: %v -> %v", l.TargetDevices, want))
			l.TargetDevices = want
		}
	}

	if c.BandwidthLimit != nil {
		if l.BandwidthLimit == nil {
			l.BandwidthLimit = &unifiBandwidthLimit{}
		}
		diffPtr(&diffs, "bandwidth_limit.enabled", c.BandwidthLimit.Enabled, &l.BandwidthLimit.Enabled, false)
		diffPtr(&diffs, "bandwidth_limit.download_limit_kbps", c.BandwidthLimit.DownloadLimitKbps, &l.BandwidthLimit.DownloadLimitKbps, false)
		diffPtr(&diffs, "bandwidth_limit.upload_limit_kbps", c.BandwidthLimit.UploadLimitKbps, &l.BandwidthLimit.UploadLimitKbps, false)
	}

	if l.Schedule.Mode == "" {
		l.Schedule.Mode = "ALWAYS"
	}
	return diffs, nil
}
