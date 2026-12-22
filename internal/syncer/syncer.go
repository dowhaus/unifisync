package syncer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"

	"github.com/dowhaus/apprun"
	"github.com/dowhaus/sets"
	"github.com/dowhaus/unifisync/internal/config"
	"github.com/dowhaus/unifisync/internal/protect"
	"go.yaml.in/yaml/v4"
)

// Option configures a Syncer.
type Option func(*Syncer)

// WithUpdate controls whether Run mutates controllers (default is dry-run).
func WithUpdate(update bool) Option {
	return func(s *Syncer) { s.update = update }
}

// WithDiff controls whether Run prints per-field diffs and unmanaged YAML snapshots.
func WithDiff(diff bool) Option {
	return func(s *Syncer) { s.diff = diff }
}

// WithPrune controls whether -u deletes unmanaged resources on the controller.
func WithPrune(prune bool) Option {
	return func(s *Syncer) { s.prune = prune }
}

// WithAllClients includes dynamic/ephemeral historical clients in drift detection.
func WithAllClients(all bool) Option {
	return func(s *Syncer) { s.allClients = all }
}

// WithStrict fails Run if any drift remains in dry-run or preflight checks fail.
func WithStrict(strict bool) Option {
	return func(s *Syncer) { s.strict = strict }
}

// WithOutput sets the writer for diff and drift YAML output.
func WithOutput(w io.Writer) Option {
	return func(s *Syncer) {
		if w != nil {
			s.out = w
		}
	}
}

// WithSummary sets the apprun.Summary receiver for run counters and status lines.
func WithSummary(sum *apprun.Summary) Option {
	return func(s *Syncer) { s.summary = sum }
}

// WithSecretResolver overrides "$VAR" secret expansion.
func WithSecretResolver(fn func(string) (string, error)) Option {
	return func(s *Syncer) {
		if fn != nil {
			s.secretFn = fn
		}
	}
}

// WithProtectClient attaches a UniFi Protect client for UNVR/Protect reconciliation.
func WithProtectClient(pc protect.Client) Option {
	return func(s *Syncer) { s.protect = pc }
}

type controllerState struct {
	groupIDByName       map[string]string
	groupNameByID       map[string]string
	zoneIDByName        map[string]string
	zoneNameByID        map[string]string
	netIDByName         map[string]string
	netNameByID         map[string]string
	portProfileIDByName map[string]string
	portProfileNameByID map[string]string
	userGroupIDByName   map[string]string
	userGroupNameByID   map[string]string
}

type sectionPlan[Live any] struct {
	creates []func(context.Context) error
	updates []func(context.Context) error
	deletes []func(context.Context) error
}

// Syncer reconciles UniFi Network and Protect configuration against Config.
type Syncer struct {
	client     Client
	protect    protect.Client
	cfg        *config.Config
	update     bool
	diff       bool
	prune      bool
	allClients bool
	strict     bool
	out        io.Writer
	summary    *apprun.Summary
	secretFn   func(string) (string, error)
}

// New constructs a validated Syncer.
func New(client Client, cfg *config.Config, opts ...Option) (*Syncer, error) {
	if cfg == nil {
		return nil, errors.New("config is required")
	}
	s := &Syncer{
		client:   client,
		cfg:      cfg,
		prune:    cfg.Prune,
		out:      io.Discard,
		secretFn: func(v string) (string, error) { return v, nil },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	if s.client == nil && s.protect == nil {
		return nil, errors.New("at least one unifi network or protect client is required")
	}
	return s, nil
}

// DriftReport holds change and unmanaged counts alongside YAML drift output.
type DriftReport struct {
	Created   int
	Updated   int
	Deleted   int
	Unmanaged int
	Drift     config.Config
}

// Run checks (and, when WithUpdate is enabled, applies) declarative UniFi state.
func (s *Syncer) Run(ctx context.Context) error {
	if s.prune && managedResourceCount(s.cfg) == 0 {
		return errors.New("refusing to delete unmanaged resources when zero managed resources are configured")
	}
	report := &DriftReport{
		Drift: config.Config{
			URL:  s.cfg.URL,
			Site: s.cfg.Site,
		},
	}

	if s.client != nil {
		if err := s.runNetwork(ctx, report); err != nil {
			return err
		}
	}
	if s.protect != nil {
		if err := s.runProtect(ctx, report); err != nil {
			return err
		}
	}

	s.renderDriftSnapshot(report)
	s.recordSummary(report)

	if s.strict && (report.Created > 0 || report.Updated > 0 || report.Deleted > 0 || report.Unmanaged > 0) {
		return fmt.Errorf("drift detected (create=%d update=%d delete=%d unmanaged=%d)",
			report.Created, report.Updated, report.Deleted, report.Unmanaged)
	}
	return nil
}

func (s *Syncer) runNetwork(ctx context.Context, report *DriftReport) error {
	st, err := s.loadState(ctx)
	if err != nil {
		return err
	}

	var allDeletes []func(context.Context) error

	// Phase 1: groups, zones, networks, port profiles.
	if err := s.runPhase(ctx, report, &allDeletes, s.firewallGroupSpec(st), s.cfg.FirewallGroups); err != nil {
		return err
	}
	if err := s.runPhase(ctx, report, &allDeletes, s.firewallZoneSpec(st), s.cfg.FirewallZones); err != nil {
		return err
	}
	if s.update {
		if st, err = s.loadState(ctx); err != nil {
			return err
		}
	}
	if err := s.runPhase(ctx, report, &allDeletes, s.userGroupSpec(st), s.cfg.UserGroups); err != nil {
		return err
	}
	if err := s.runPhase(ctx, report, &allDeletes, s.networkSpec(st), s.cfg.Networks); err != nil {
		return err
	}
	if s.update {
		if st, err = s.loadState(ctx); err != nil {
			return err
		}
	}
	if err := s.runPhase(ctx, report, &allDeletes, s.portProfileSpec(st), s.cfg.PortProfiles); err != nil {
		return err
	}
	if s.update {
		if st, err = s.loadState(ctx); err != nil {
			return err
		}
	}

	// Phase 2: devices, AP groups, routes, clients, DNS, WLANs, port forwards, policies, site settings.
	if err := s.reconcileDevices(ctx, report, st); err != nil {
		return err
	}
	if err := s.runPhase(ctx, report, &allDeletes, s.apGroupSpec(), s.cfg.APGroups); err != nil {
		return err
	}
	if err := s.runPhase(ctx, report, &allDeletes, s.routeSpec(), s.cfg.Routes); err != nil {
		return err
	}
	if err := s.runPhase(ctx, report, &allDeletes, s.clientSpec(st), s.cfg.Clients); err != nil {
		return err
	}
	if err := s.runPhase(ctx, report, &allDeletes, s.dnsSpec(), s.cfg.DNSRecords); err != nil {
		return err
	}
	if err := s.runPhase(ctx, report, &allDeletes, s.wlanSpec(st), s.cfg.WLANs); err != nil {
		return err
	}
	if err := s.runPhase(ctx, report, &allDeletes, s.portForwardSpec(st), s.cfg.PortForwards); err != nil {
		return err
	}
	if err := s.runPhase(ctx, report, &allDeletes, s.trafficRuleSpec(st), s.cfg.TrafficRules); err != nil {
		return err
	}
	if err := s.runPhase(ctx, report, &allDeletes, s.qosRuleSpec(st), s.cfg.QoSRules); err != nil {
		return err
	}
	policyIndices, err := config.ResolveFirewallPolicyIndices(s.cfg.FirewallPolicies)
	if err != nil {
		return err
	}
	policyIndexByName := make(map[string]int, len(s.cfg.FirewallPolicies))
	for i, p := range s.cfg.FirewallPolicies {
		policyIndexByName[p.Name] = policyIndices[i]
	}
	if err := s.runPhase(ctx, report, &allDeletes, s.firewallPolicySpec(st, policyIndexByName), s.cfg.FirewallPolicies); err != nil {
		return err
	}
	if s.update {
		if err := s.reorderFirewallPolicies(ctx, policyIndexByName); err != nil {
			return err
		}
	}
	if err := s.reconcileSiteSettings(ctx, report); err != nil {
		return err
	}

	// Phase 3: apply deletes in reverse dependency order when --prune is enabled.
	if s.update && s.prune {
		for _, delFn := range slices.Backward(allDeletes) {
			if err := delFn(ctx); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Syncer) loadState(ctx context.Context) (*controllerState, error) {
	groups, err := s.client.ListFirewallGroup(ctx, s.cfg.Site)
	if err != nil {
		return nil, fmt.Errorf("list firewall groups: %w", err)
	}
	zones, err := s.client.ListFirewallZone(ctx, s.cfg.Site)
	if err != nil {
		return nil, fmt.Errorf("list firewall zones: %w", err)
	}
	nets, err := s.client.ListNetwork(ctx, s.cfg.Site)
	if err != nil {
		return nil, fmt.Errorf("list networks: %w", err)
	}
	profiles, err := s.client.ListPortProfile(ctx, s.cfg.Site)
	if err != nil {
		return nil, fmt.Errorf("list port profiles: %w", err)
	}
	userGroups, err := s.client.ListUserGroup(ctx, s.cfg.Site)
	if err != nil {
		return nil, fmt.Errorf("list user groups: %w", err)
	}
	st := &controllerState{
		groupIDByName:       make(map[string]string, len(groups)),
		groupNameByID:       make(map[string]string, len(groups)),
		zoneIDByName:        make(map[string]string, len(zones)),
		zoneNameByID:        make(map[string]string, len(zones)),
		netIDByName:         make(map[string]string, len(nets)),
		netNameByID:         make(map[string]string, len(nets)),
		portProfileIDByName: make(map[string]string, len(profiles)),
		portProfileNameByID: make(map[string]string, len(profiles)),
		userGroupIDByName:   make(map[string]string, len(userGroups)),
		userGroupNameByID:   make(map[string]string, len(userGroups)),
	}
	for _, g := range groups {
		st.groupIDByName[g.Name] = g.ID
		st.groupNameByID[g.ID] = g.Name
	}
	for _, z := range zones {
		st.zoneIDByName[z.Name] = z.ID
		st.zoneNameByID[z.ID] = z.Name
	}
	for _, n := range nets {
		st.netIDByName[n.Name] = n.ID
		st.netNameByID[n.ID] = n.Name
	}
	for _, p := range profiles {
		st.portProfileIDByName[p.Name] = p.ID
		st.portProfileNameByID[p.ID] = p.Name
	}
	for _, ug := range userGroups {
		st.userGroupIDByName[ug.Name] = ug.ID
		st.userGroupNameByID[ug.ID] = ug.Name
	}
	return st, nil
}

type resourceSpec[Cfg any, Live any] struct {
	kind         string
	list         func(context.Context) ([]Live, error)
	keyCfg       func(Cfg) string
	keyLive      func(Live) string
	isSystem     func(Live) bool
	canDelete    func(Live) bool
	idLive       func(Live) string
	buildNew     func(Cfg) (*Live, error)
	apply        func(Cfg, *Live) ([]string, error)
	create       func(context.Context, *Live) (*Live, error)
	update       func(context.Context, *Live) (*Live, error)
	delete       func(context.Context, string) error
	addUnmanaged func(*config.Config, Live)
}

func (s *Syncer) runPhase[Cfg any, Live any](
	ctx context.Context,
	report *DriftReport,
	allDeletes *[]func(context.Context) error,
	spec resourceSpec[Cfg, Live],
	desired []Cfg,
) error {
	plan, err := s.planSection(ctx, report, spec, desired)
	if err != nil {
		return err
	}
	if s.update {
		for _, fn := range plan.creates {
			if err := fn(ctx); err != nil {
				return err
			}
		}
		for _, fn := range plan.updates {
			if err := fn(ctx); err != nil {
				return err
			}
		}
		*allDeletes = append(*allDeletes, plan.deletes...)
	}
	return nil
}

func (s *Syncer) planSection[Cfg any, Live any](
	ctx context.Context,
	report *DriftReport,
	spec resourceSpec[Cfg, Live],
	desired []Cfg,
) (sectionPlan[Live], error) {
	var plan sectionPlan[Live]
	liveItems, err := spec.list(ctx)
	if err != nil {
		return plan, fmt.Errorf("list %s: %w", spec.kind, err)
	}

	byKey := make(map[string]Live, len(liveItems))
	for _, item := range liveItems {
		byKey[spec.keyLive(item)] = item
	}

	managedKeys := sets.New[string]()
	for _, cfgItem := range desired {
		key := spec.keyCfg(cfgItem)
		managedKeys.Add(key)

		liveItem, exists := byKey[key]
		if !exists {
			created, err := spec.buildNew(cfgItem)
			if err != nil {
				return plan, fmt.Errorf("%s %s: %w", spec.kind, key, err)
			}
			report.Created++
			s.writeLine("+ %s %s", spec.kind, key)
			slog.Info("create planned", "kind", spec.kind, "key", key, "update", s.update)
			plan.creates = append(plan.creates, func(ctx context.Context) error {
				_, err := spec.create(ctx, created)
				if err != nil {
					return fmt.Errorf("create %s %s: %w", spec.kind, key, err)
				}
				return nil
			})
			continue
		}

		updated := liveItem
		diffs, err := spec.apply(cfgItem, &updated)
		if err != nil {
			return plan, fmt.Errorf("%s %s: %w", spec.kind, key, err)
		}
		if len(diffs) == 0 {
			continue
		}
		report.Updated++
		if s.diff || !s.update {
			s.writeLine("~ %s %s: %s", spec.kind, key, formatSummaryDiffs(diffs))
		}
		slog.Info("update planned", "kind", spec.kind, "key", key, "changes", formatSummaryDiffs(diffs), "update", s.update)
		plan.updates = append(plan.updates, func(ctx context.Context) error {
			_, err := spec.update(ctx, &updated)
			if err != nil {
				return fmt.Errorf("update %s %s: %w", spec.kind, key, err)
			}
			return nil
		})
	}

	var extraKeys []string
	extraMap := make(map[string]Live)
	for _, item := range liveItems {
		key := spec.keyLive(item)
		if managedKeys.Contains(key) || spec.isSystem(item) {
			continue
		}
		extraKeys = append(extraKeys, key)
		extraMap[key] = item
	}
	slices.Sort(extraKeys)

	for _, key := range extraKeys {
		item := extraMap[key]
		if s.prune && spec.canDelete != nil && spec.canDelete(item) {
			report.Deleted++
			id := spec.idLive(item)
			s.writeLine("- %s %s", spec.kind, key)
			slog.Info("delete planned", "kind", spec.kind, "key", key, "update", s.update)
			plan.deletes = append(plan.deletes, func(ctx context.Context) error {
				if err := spec.delete(ctx, id); err != nil {
					return fmt.Errorf("delete %s %s: %w", spec.kind, key, err)
				}
				return nil
			})
		} else {
			report.Unmanaged++
			spec.addUnmanaged(&report.Drift, item)
			slog.Info("unmanaged resource", "kind", spec.kind, "key", key)
		}
	}
	return plan, nil
}

func (s *Syncer) renderDriftSnapshot(report *DriftReport) {
	if report.Unmanaged == 0 || (s.update && !s.diff) {
		return
	}
	formatDriftFirewallPolicies(report.Drift.FirewallPolicies, s.cfg.FirewallPolicies)
	if raw, err := yaml.Marshal(&report.Drift); err == nil {
		s.writeLine("# Unmanaged live resources (copy into config.yaml to adopt):")
		s.writeLine("%s", string(raw))
	}
}

func managedResourceCount(cfg *config.Config) int {
	n := len(cfg.FirewallGroups) + len(cfg.FirewallZones) + len(cfg.Networks) +
		len(cfg.Clients) + len(cfg.DNSRecords) + len(cfg.UserGroups) + len(cfg.WLANs) +
		len(cfg.PortForwards) + len(cfg.TrafficRules) + len(cfg.QoSRules) + len(cfg.FirewallPolicies) + len(cfg.PortProfiles) +
		len(cfg.Devices) + len(cfg.APGroups) + len(cfg.Routes)
	if cfg.SiteSettings != nil {
		n++
	}
	if cfg.Protect != nil {
		n += len(cfg.Protect.Cameras) + len(cfg.Protect.Lights) + len(cfg.Protect.Chimes) + len(cfg.Protect.Sensors)
	}
	return n
}

func (s *Syncer) recordSummary(report *DriftReport) {
	if s.summary == nil {
		return
	}
	mode := "dry-run"
	if s.update {
		if s.prune {
			mode = "apply+delete-unmanaged"
		} else {
			mode = "apply"
		}
	}
	managed := managedResourceCount(s.cfg)
	s.summary.SetCounter("managed", int64(managed))
	s.summary.SetCounter("created", int64(report.Created))
	s.summary.SetCounter("updated", int64(report.Updated))
	s.summary.SetCounter("deleted", int64(report.Deleted))
	s.summary.SetCounter("unmanaged", int64(report.Unmanaged))
	s.summary.AddLinef("mode=%s managed=%d created=%d updated=%d deleted=%d unmanaged=%d",
		mode, managed, report.Created, report.Updated, report.Deleted, report.Unmanaged)
}

func (s *Syncer) writeLine(format string, args ...any) {
	if _, err := fmt.Fprintf(s.out, format+"\n", args...); err != nil {
		slog.Debug("write output line failed", "err", err)
	}
}
