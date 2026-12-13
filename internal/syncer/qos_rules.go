package syncer

import (
	"context"
	"fmt"
	"strings"

	"github.com/dowhaus/unifisync/internal/config"
	"github.com/filipowm/go-unifi/v2/unifi"
)

type unifiQoSRule struct {
	ID                string           `json:"_id,omitempty"`
	Name              string           `json:"name"`
	Enabled           bool             `json:"enabled"`
	Objective         string           `json:"objective"`
	DownloadLimitKbps int              `json:"download_limit_kbps,omitempty"`
	UploadLimitKbps   int              `json:"upload_limit_kbps,omitempty"`
	DownloadBurst     string           `json:"download_burst,omitempty"`
	UploadBurst       string           `json:"upload_burst,omitempty"`
	Source            unifiQoSEndpoint `json:"source"`
	Destination       unifiQoSEndpoint `json:"destination"`
	Schedule          unifiQoSSchedule `json:"schedule"`
}

type unifiQoSEndpoint struct {
	MatchingTarget string   `json:"matching_target"`
	NetworkIDs     []string `json:"network_ids,omitempty"`
	ClientMACs     []string `json:"client_macs,omitempty"`
	IPs            []string `json:"ips,omitempty"`
}

type unifiQoSSchedule struct {
	Mode string `json:"mode"`
}

func (s *Syncer) qosRulesPath() string {
	return fmt.Sprintf("%s/site/%s/qos-rules", unifi.NewStyleAPI.ApiV2Path, s.cfg.Site)
}

func (s *Syncer) qosRuleSpec(st *controllerState) resourceSpec[config.QoSRule, unifiQoSRule] {
	return resourceSpec[config.QoSRule, unifiQoSRule]{
		kind: "qos_rule",
		list: func(ctx context.Context) ([]unifiQoSRule, error) {
			var rules []unifiQoSRule
			if err := s.client.Get(ctx, s.qosRulesPath(), nil, &rules); err != nil {
				return nil, err
			}
			return rules, nil
		},
		keyCfg:    func(c config.QoSRule) string { return c.Name },
		keyLive:   func(l unifiQoSRule) string { return l.Name },
		idLive:    func(l unifiQoSRule) string { return l.ID },
		isSystem:  func(l unifiQoSRule) bool { return l.Name == "" },
		canDelete: func(l unifiQoSRule) bool { return l.ID != "" },
		create: func(ctx context.Context, d *unifiQoSRule) (*unifiQoSRule, error) {
			var created unifiQoSRule
			if err := s.client.Post(ctx, s.qosRulesPath(), d, &created); err != nil {
				return nil, err
			}
			return &created, nil
		},
		update: func(ctx context.Context, d *unifiQoSRule) (*unifiQoSRule, error) {
			var updated unifiQoSRule
			if err := s.client.Put(ctx, s.qosRulesPath()+"/"+d.ID, d, &updated); err != nil {
				return nil, err
			}
			return &updated, nil
		},
		delete: func(ctx context.Context, id string) error {
			return s.client.Delete(ctx, s.qosRulesPath()+"/"+id, struct{}{}, nil)
		},
		addUnmanaged: func(dst *config.Config, l unifiQoSRule) {
			dst.QoSRules = append(dst.QoSRules, config.QoSRule{
				Name:              l.Name,
				Enabled:           new(l.Enabled),
				Objective:         l.Objective,
				DownloadLimitKbps: intPtrIfNonZero(l.DownloadLimitKbps),
				UploadLimitKbps:   intPtrIfNonZero(l.UploadLimitKbps),
				DownloadBurst:     l.DownloadBurst,
				UploadBurst:       l.UploadBurst,
				Source:            qosEndpointFromLive(l.Source, st),
				Destination:       qosEndpointFromLive(l.Destination, st),
			})
		},
		buildNew: func(c config.QoSRule) (*unifiQoSRule, error) {
			r := unifiQoSRule{
				Name:        c.Name,
				Enabled:     true,
				Objective:   "LIMIT",
				Source:      unifiQoSEndpoint{MatchingTarget: "ANY"},
				Destination: unifiQoSEndpoint{MatchingTarget: "ANY"},
				Schedule:    unifiQoSSchedule{Mode: "ALWAYS"},
			}
			if _, err := applyQoSRuleConfig(c, &r, st); err != nil {
				return nil, err
			}
			return &r, nil
		},
		apply: func(c config.QoSRule, l *unifiQoSRule) ([]string, error) {
			return applyQoSRuleConfig(c, l, st)
		},
	}
}

func qosEndpointFromLive(e unifiQoSEndpoint, st *controllerState) config.QoSEndpoint {
	var macs []string
	if len(e.ClientMACs) > 0 {
		macs = make([]string, 0, len(e.ClientMACs))
		for _, m := range e.ClientMACs {
			macs = append(macs, strings.ToLower(m))
		}
		macs = config.SortedUnique(macs)
	}
	return config.QoSEndpoint{
		MatchingTarget: e.MatchingTarget,
		Networks:       namesForIDs(e.NetworkIDs, st.netNameByID),
		ClientMACs:     macs,
		IPs:            config.SortedUnique(e.IPs),
	}
}

func applyQoSRuleConfig(c config.QoSRule, l *unifiQoSRule, st *controllerState) ([]string, error) {
	var diffs []string
	diffPtr(&diffs, "enabled", c.Enabled, &l.Enabled, false)
	diffRequiredString(&diffs, "objective", c.Objective, &l.Objective)
	diffPtr(&diffs, "download_limit_kbps", c.DownloadLimitKbps, &l.DownloadLimitKbps, false)
	diffPtr(&diffs, "upload_limit_kbps", c.UploadLimitKbps, &l.UploadLimitKbps, false)
	diffRequiredString(&diffs, "download_burst", c.DownloadBurst, &l.DownloadBurst)
	diffRequiredString(&diffs, "upload_burst", c.UploadBurst, &l.UploadBurst)

	if err := applyQoSEndpoint(&diffs, "source", c.Source, &l.Source, st); err != nil {
		return nil, err
	}
	if err := applyQoSEndpoint(&diffs, "destination", c.Destination, &l.Destination, st); err != nil {
		return nil, err
	}
	if l.Schedule.Mode == "" {
		l.Schedule.Mode = "ALWAYS"
	}
	return diffs, nil
}

func applyQoSEndpoint(diffs *[]string, prefix string, c config.QoSEndpoint, l *unifiQoSEndpoint, st *controllerState) error {
	diffRequiredString(diffs, prefix+".matching_target", c.MatchingTarget, &l.MatchingTarget)
	if c.Networks != nil {
		netIDs, err := resolveNetworkIDs(c.Networks, st.netIDByName)
		if err != nil {
			return err
		}
		diffStringSlice(diffs, prefix+".networks", netIDs, &l.NetworkIDs)
	}
	if c.ClientMACs != nil {
		macs := make([]string, 0, len(c.ClientMACs))
		for _, m := range c.ClientMACs {
			macs = append(macs, strings.ToLower(strings.TrimSpace(m)))
		}
		diffStringSlice(diffs, prefix+".client_macs", macs, &l.ClientMACs)
	}
	diffStringSlice(diffs, prefix+".ips", c.IPs, &l.IPs)
	return nil
}
