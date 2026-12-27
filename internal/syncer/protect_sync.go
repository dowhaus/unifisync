package syncer

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/dowhaus/sets"
	"github.com/dowhaus/unifisync/internal/config"
	"github.com/dowhaus/unifisync/internal/protect"
)

func (s *Syncer) runProtect(ctx context.Context, report *DriftReport) error {
	var pc config.ProtectConfig
	if s.cfg.Protect != nil {
		pc = *s.cfg.Protect
	}
	if err := syncProtectHardware(ctx, s, report, protectSpec[config.ProtectCamera, protect.Camera, protect.CameraPatch]{
		kind:         "protect_camera",
		list:         s.protect.ListCameras,
		keyCfg:       func(c config.ProtectCamera) string { return c.MAC },
		optionalCfg:  func(c config.ProtectCamera) bool { return c.Optional },
		keyLive:      func(l protect.Camera) string { return normalizeLiveMAC(l.MAC) },
		idLive:       func(l protect.Camera) string { return l.ID },
		patch:        s.protect.UpdateCamera,
		buildPatch:   buildCameraPatch,
		addUnmanaged: addUnmanagedCamera,
	}, pc.Cameras); err != nil {
		return err
	}
	if err := syncProtectHardware(ctx, s, report, protectSpec[config.ProtectLight, protect.Light, protect.LightPatch]{
		kind:         "protect_light",
		list:         s.protect.ListLights,
		keyCfg:       func(c config.ProtectLight) string { return c.MAC },
		keyLive:      func(l protect.Light) string { return normalizeLiveMAC(l.MAC) },
		idLive:       func(l protect.Light) string { return l.ID },
		patch:        s.protect.UpdateLight,
		buildPatch:   buildLightPatch,
		addUnmanaged: addUnmanagedLight,
	}, pc.Lights); err != nil {
		return err
	}
	if err := syncProtectHardware(ctx, s, report, protectSpec[config.ProtectChime, protect.Chime, protect.ChimePatch]{
		kind:         "protect_chime",
		list:         s.protect.ListChimes,
		keyCfg:       func(c config.ProtectChime) string { return c.MAC },
		keyLive:      func(l protect.Chime) string { return normalizeLiveMAC(l.MAC) },
		idLive:       func(l protect.Chime) string { return l.ID },
		patch:        s.protect.UpdateChime,
		buildPatch:   buildChimePatch,
		addUnmanaged: addUnmanagedChime,
	}, pc.Chimes); err != nil {
		return err
	}
	return syncProtectHardware(ctx, s, report, protectSpec[config.ProtectSensor, protect.Sensor, protect.SensorPatch]{
		kind:    "protect_sensor",
		list:    s.protect.ListSensors,
		keyCfg:  func(c config.ProtectSensor) string { return c.MAC },
		keyLive: func(l protect.Sensor) string { return normalizeLiveMAC(l.MAC) },
		idLive:  func(l protect.Sensor) string { return l.ID },
		patch:   s.protect.UpdateSensor,
		buildPatch: func(c config.ProtectSensor, l protect.Sensor) (protect.SensorPatch, []string) {
			var d []string
			var p protect.SensorPatch
			if c.Name != nil && *c.Name != l.Name {
				d = append(d, fmt.Sprintf("name: %q -> %q", l.Name, *c.Name))
				p.Name = c.Name
			}
			return p, d
		},
		addUnmanaged: func(dst *config.ProtectConfig, l protect.Sensor) {
			dst.Sensors = append(dst.Sensors, config.ProtectSensor{
				MAC:  normalizeLiveMAC(l.MAC),
				Name: strPtrIfNonEmpty(l.Name),
			})
		},
	}, pc.Sensors)
}

type protectSpec[Cfg, Live, Patch any] struct {
	kind         string
	list         func(context.Context) ([]Live, error)
	keyCfg       func(Cfg) string
	optionalCfg  func(Cfg) bool
	keyLive      func(Live) string
	idLive       func(Live) string
	patch        func(context.Context, string, Patch) (*Live, error)
	buildPatch   func(Cfg, Live) (Patch, []string)
	addUnmanaged func(*config.ProtectConfig, Live)
}

func syncProtectHardware[Cfg, Live, Patch any](
	ctx context.Context,
	s *Syncer,
	report *DriftReport,
	spec protectSpec[Cfg, Live, Patch],
	desired []Cfg,
) error {
	liveItems, err := spec.list(ctx)
	if err != nil {
		return fmt.Errorf("list %s: %w", spec.kind, err)
	}
	byKey := make(map[string]Live, len(liveItems))
	for _, item := range liveItems {
		byKey[spec.keyLive(item)] = item
	}

	managed := sets.New[string]()
	for _, cfgItem := range desired {
		key := spec.keyCfg(cfgItem)
		managed.Add(key)
		liveItem, ok := byKey[key]
		if !ok {
			if spec.optionalCfg != nil && spec.optionalCfg(cfgItem) {
				slog.Info("skipping unadopted optional resource", "kind", spec.kind, "key", key)
				continue
			}
			return fmt.Errorf("%s %s is not adopted in Protect", spec.kind, key)
		}
		patchBody, diffs := spec.buildPatch(cfgItem, liveItem)
		if len(diffs) == 0 {
			continue
		}
		report.Updated++
		if s.diff || !s.update {
			s.writeLine("~ %s %s: %s", spec.kind, key, formatSummaryDiffs(diffs))
		}
		slog.Info("update planned", "kind", spec.kind, "key", key, "changes", formatSummaryDiffs(diffs), "update", s.update)
		if s.update {
			if _, err := spec.patch(ctx, spec.idLive(liveItem), patchBody); err != nil {
				return fmt.Errorf("update %s %s: %w", spec.kind, key, err)
			}
		}
	}

	var extraKeys []string
	for k := range byKey {
		if !managed.Contains(k) {
			extraKeys = append(extraKeys, k)
		}
	}
	slices.Sort(extraKeys)
	for _, k := range extraKeys {
		report.Unmanaged++
		if report.Drift.Protect == nil {
			report.Drift.Protect = &config.ProtectConfig{URL: s.protectURLForDrift()}
		}
		spec.addUnmanaged(report.Drift.Protect, byKey[k])
		slog.Info("unmanaged resource", "kind", spec.kind, "key", k)
	}
	return nil
}

func (s *Syncer) protectURLForDrift() string {
	if s.cfg.Protect != nil {
		return s.cfg.Protect.URL
	}
	return ""
}

func buildCameraPatch(c config.ProtectCamera, l protect.Camera) (protect.CameraPatch, []string) {
	var d []string
	var p protect.CameraPatch
	if patchOptField(&d, "name", c.Name, l.Name) {
		p.Name = c.Name
	}
	if patchOptField(&d, "is_mic_enabled", c.IsMicEnabled, l.IsMicEnabled) {
		p.IsMicEnabled = c.IsMicEnabled
	}
	if patchOptField(&d, "mic_volume", c.MicVolume, l.MicVolume) {
		p.MicVolume = c.MicVolume
	}
	if c.VideoMode != "" && c.VideoMode != l.VideoMode {
		d = append(d, fmt.Sprintf("video_mode: %q -> %q", l.VideoMode, c.VideoMode))
		p.VideoMode = new(c.VideoMode)
	}
	if c.HDRType != "" && c.HDRType != l.HDRType {
		d = append(d, fmt.Sprintf("hdr_type: %q -> %q", l.HDRType, c.HDRType))
		p.HDRType = new(c.HDRType)
	}
	if c.OSDSettings != nil && !osdEqual(c.OSDSettings, l.OSDSettings) {
		d = append(d, "osd_settings changed")
		p.OSDSettings = c.OSDSettings
	}
	if c.LEDSettings != nil && !ledEqual(c.LEDSettings, l.LEDSettings) {
		d = append(d, "led_settings changed")
		p.LEDSettings = c.LEDSettings
	}
	if c.LCDMessage != nil && !lcdEqual(c.LCDMessage, l.LCDMessage) {
		d = append(d, "lcd_message changed")
		p.LCDMessage = c.LCDMessage
	}
	if c.SmartDetectSettings != nil && !smartEqual(c.SmartDetectSettings, l.SmartDetectSettings) {
		d = append(d, "smart_detect_settings changed")
		p.SmartDetectSettings = c.SmartDetectSettings
	}
	return p, d
}

func addUnmanagedCamera(dst *config.ProtectConfig, l protect.Camera) {
	dst.Cameras = append(dst.Cameras, config.ProtectCamera{
		MAC:                 normalizeLiveMAC(l.MAC),
		Name:                strPtrIfNonEmpty(l.Name),
		IsMicEnabled:        new(l.IsMicEnabled),
		MicVolume:           new(l.MicVolume),
		VideoMode:           l.VideoMode,
		HDRType:             l.HDRType,
		OSDSettings:         l.OSDSettings,
		LEDSettings:         l.LEDSettings,
		LCDMessage:          l.LCDMessage,
		SmartDetectSettings: l.SmartDetectSettings,
	})
}

func buildLightPatch(c config.ProtectLight, l protect.Light) (protect.LightPatch, []string) {
	var d []string
	var p protect.LightPatch
	if patchOptField(&d, "name", c.Name, l.Name) {
		p.Name = c.Name
	}
	if patchOptField(&d, "is_light_force_enabled", c.IsLightForceEnabled, l.IsLightForceEnabled) {
		p.IsLightForceEnabled = c.IsLightForceEnabled
	}
	if c.LightModeSettings != nil && !ptrStructEqual(c.LightModeSettings, l.LightModeSettings) {
		d = append(d, "light_mode_settings changed")
		p.LightModeSettings = c.LightModeSettings
	}
	if c.LightDeviceSettings != nil && !lightDevEqual(c.LightDeviceSettings, l.LightDeviceSettings) {
		d = append(d, "light_device_settings changed")
		p.LightDeviceSettings = c.LightDeviceSettings
	}
	return p, d
}

func addUnmanagedLight(dst *config.ProtectConfig, l protect.Light) {
	dst.Lights = append(dst.Lights, config.ProtectLight{
		MAC:                 normalizeLiveMAC(l.MAC),
		Name:                strPtrIfNonEmpty(l.Name),
		IsLightForceEnabled: boolPtrIfTrue(l.IsLightForceEnabled),
		LightModeSettings:   l.LightModeSettings,
		LightDeviceSettings: l.LightDeviceSettings,
	})
}

func buildChimePatch(c config.ProtectChime, l protect.Chime) (protect.ChimePatch, []string) {
	var d []string
	var p protect.ChimePatch
	if patchOptField(&d, "name", c.Name, l.Name) {
		p.Name = c.Name
	}
	if patchOptField(&d, "volume", c.Volume, l.Volume) {
		p.Volume = c.Volume
	}
	if patchOptField(&d, "enabled", c.Enabled, l.Enabled) {
		p.Enabled = c.Enabled
	}
	return p, d
}

func addUnmanagedChime(dst *config.ProtectConfig, l protect.Chime) {
	dst.Chimes = append(dst.Chimes, config.ProtectChime{
		MAC:     normalizeLiveMAC(l.MAC),
		Name:    strPtrIfNonEmpty(l.Name),
		Volume:  new(l.Volume),
		Enabled: new(l.Enabled),
	})
}

func patchOptField[T comparable](d *[]string, field string, want *T, have T) bool {
	if want == nil || *want == have {
		return false
	}
	*d = append(*d, fmt.Sprintf("%s: %v -> %v", field, have, *want))
	return true
}

func ptrOptEqual[T comparable](a, b *T) bool {
	if a == nil {
		return true
	}
	if b == nil {
		return false
	}
	return *a == *b
}

func ptrStructEqual[T comparable](a, b *T) bool {
	if b == nil {
		return false
	}
	return *a == *b
}

func osdEqual(a, b *protect.CameraOSDSettings) bool {
	if b == nil {
		return false
	}
	return ptrOptEqual(a.IsNameEnabled, b.IsNameEnabled) &&
		ptrOptEqual(a.IsDateEnabled, b.IsDateEnabled) &&
		ptrOptEqual(a.IsLogoEnabled, b.IsLogoEnabled) &&
		ptrOptEqual(a.IsDebugEnabled, b.IsDebugEnabled)
}

func ledEqual(a, b *protect.CameraLEDSettings) bool {
	if b == nil {
		return false
	}
	return ptrOptEqual(a.IsEnabled, b.IsEnabled) && ptrOptEqual(a.BlinkRate, b.BlinkRate)
}

func lcdEqual(a, b *protect.CameraLCDMessage) bool {
	if b == nil {
		return false
	}
	return (a.Type == "" || a.Type == b.Type) &&
		(a.Text == "" || a.Text == b.Text) &&
		ptrOptEqual(a.ResetAt, b.ResetAt)
}

func smartEqual(a, b *protect.CameraSmartDetectConfig) bool {
	if b == nil {
		return false
	}
	return (a.ObjectTypes == nil || slices.Equal(config.SortedUnique(a.ObjectTypes), config.SortedUnique(b.ObjectTypes))) &&
		(a.AudioTypes == nil || slices.Equal(config.SortedUnique(a.AudioTypes), config.SortedUnique(b.AudioTypes)))
}

func lightDevEqual(a, b *protect.LightDeviceSettings) bool {
	if b == nil {
		return false
	}
	return ptrOptEqual(a.IsIndicatorEnabled, b.IsIndicatorEnabled) &&
		ptrOptEqual(a.PIRDuration, b.PIRDuration) &&
		ptrOptEqual(a.PIRSensitivity, b.PIRSensitivity) &&
		ptrOptEqual(a.LEDLevel, b.LEDLevel)
}

func normalizeLiveMAC(raw string) string {
	if norm, err := config.NormalizeMAC(raw); err == nil {
		return norm
	}
	return strings.ToLower(strings.TrimSpace(raw))
}
