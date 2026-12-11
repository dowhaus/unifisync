// Package protect provides a client for the UniFi Protect Integration API v1.
package protect

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const integrationPrefix = "/proxy/protect/integration/v1"

// Client defines the UniFi Protect Integration API v1 operations used by unifisync.
type Client interface {
	ListCameras(ctx context.Context) ([]Camera, error)
	UpdateCamera(ctx context.Context, id string, patch CameraPatch) (*Camera, error)

	ListLights(ctx context.Context) ([]Light, error)
	UpdateLight(ctx context.Context, id string, patch LightPatch) (*Light, error)

	ListChimes(ctx context.Context) ([]Chime, error)
	UpdateChime(ctx context.Context, id string, patch ChimePatch) (*Chime, error)

	ListSensors(ctx context.Context) ([]Sensor, error)
	UpdateSensor(ctx context.Context, id string, patch SensorPatch) (*Sensor, error)
}

// Config configures a Protect Integration API client.
type Config struct {
	URL           string
	APIKey        string
	Timeout       time.Duration
	SkipVerifySSL bool
}

// Option customizes an HTTP Protect client.
type Option func(*httpClient)

// WithHTTPClient overrides the underlying *http.Client (useful for tests).
func WithHTTPClient(hc *http.Client) Option {
	return func(c *httpClient) {
		if hc != nil {
			c.http = hc
		}
	}
}

type httpClient struct {
	baseURL string
	apiKey  string
	http    *http.Client
}

// New constructs a validated UniFi Protect Integration API v1 client.
func New(cfg Config, opts ...Option) (Client, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.URL), "/")
	if base == "" {
		return nil, errors.New("protect url is required")
	}
	if strings.TrimSpace(cfg.APIKey) == "" {
		return nil, errors.New("protect api key is required")
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	c := &httpClient{
		baseURL: base + integrationPrefix,
		apiKey:  cfg.APIKey,
		http: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion:         tls.VersionTLS12,
					InsecureSkipVerify: cfg.SkipVerifySSL, //nolint:gosec // explicit opt-in via config
				},
			},
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c, nil
}

// Camera represents a UniFi Protect camera from /v1/cameras.
type Camera struct {
	ID                  string                   `json:"id"`
	MAC                 string                   `json:"mac"`
	Name                string                   `json:"name"`
	State               string                   `json:"state,omitempty"`
	IsMicEnabled        bool                     `json:"isMicEnabled"`
	MicVolume           int                      `json:"micVolume"`
	VideoMode           string                   `json:"videoMode,omitempty"`
	HDRType             string                   `json:"hdrType,omitempty"`
	OSDSettings         *CameraOSDSettings       `json:"osdSettings,omitempty"`
	LEDSettings         *CameraLEDSettings       `json:"ledSettings,omitempty"`
	LCDMessage          *CameraLCDMessage        `json:"lcdMessage,omitempty"`
	SmartDetectSettings *CameraSmartDetectConfig `json:"smartDetectSettings,omitempty"`
}

// CameraOSDSettings configures camera on-screen overlays.
type CameraOSDSettings struct {
	IsNameEnabled  *bool `json:"isNameEnabled,omitempty" yaml:"is_name_enabled,omitempty"`
	IsDateEnabled  *bool `json:"isDateEnabled,omitempty" yaml:"is_date_enabled,omitempty"`
	IsLogoEnabled  *bool `json:"isLogoEnabled,omitempty" yaml:"is_logo_enabled,omitempty"`
	IsDebugEnabled *bool `json:"isDebugEnabled,omitempty" yaml:"is_debug_enabled,omitempty"`
}

// CameraLEDSettings configures camera status LED settings.
type CameraLEDSettings struct {
	IsEnabled *bool `json:"isEnabled,omitempty" yaml:"is_enabled,omitempty"`
	BlinkRate *int  `json:"blinkRate,omitempty" yaml:"blink_rate,omitempty"`
}

// CameraLCDMessage configures smart doorbell LCD screen text.
type CameraLCDMessage struct {
	Type    string `json:"type,omitempty" yaml:"type,omitempty"`
	Text    string `json:"text,omitempty" yaml:"text,omitempty"`
	ResetAt *int64 `json:"resetAt,omitempty" yaml:"reset_at,omitempty"`
}

// CameraSmartDetectConfig configures AI object/audio detection types.
type CameraSmartDetectConfig struct {
	ObjectTypes []string `json:"objectTypes,omitempty" yaml:"object_types,omitempty"`
	AudioTypes  []string `json:"audioTypes,omitempty" yaml:"audio_types,omitempty"`
}

// CameraPatch contains fields sent to PATCH /v1/cameras/{id}.
type CameraPatch struct {
	Name                *string                  `json:"name,omitempty"`
	IsMicEnabled        *bool                    `json:"isMicEnabled,omitempty"`
	MicVolume           *int                     `json:"micVolume,omitempty"`
	VideoMode           *string                  `json:"videoMode,omitempty"`
	HDRType             *string                  `json:"hdrType,omitempty"`
	OSDSettings         *CameraOSDSettings       `json:"osdSettings,omitempty"`
	LEDSettings         *CameraLEDSettings       `json:"ledSettings,omitempty"`
	LCDMessage          *CameraLCDMessage        `json:"lcdMessage,omitempty"`
	SmartDetectSettings *CameraSmartDetectConfig `json:"smartDetectSettings,omitempty"`
}

// Light represents a UniFi Protect floodlight from /v1/lights.
type Light struct {
	ID                  string               `json:"id"`
	MAC                 string               `json:"mac"`
	Name                string               `json:"name"`
	IsLightForceEnabled bool                 `json:"isLightForceEnabled"`
	LightModeSettings   *LightModeSettings   `json:"lightModeSettings,omitempty"`
	LightDeviceSettings *LightDeviceSettings `json:"lightDeviceSettings,omitempty"`
}

// LightModeSettings configures when a Protect light activates.
type LightModeSettings struct {
	Mode     string `json:"mode,omitempty" yaml:"mode,omitempty"`
	EnableAt string `json:"enableAt,omitempty" yaml:"enable_at,omitempty"`
}

// LightDeviceSettings configures Protect floodlight hardware parameters.
type LightDeviceSettings struct {
	IsIndicatorEnabled *bool `json:"isIndicatorEnabled,omitempty" yaml:"is_indicator_enabled,omitempty"`
	PIRDuration        *int  `json:"pirDuration,omitempty" yaml:"pir_duration,omitempty"`
	PIRSensitivity     *int  `json:"pirSensitivity,omitempty" yaml:"pir_sensitivity,omitempty"`
	LEDLevel           *int  `json:"ledLevel,omitempty" yaml:"led_level,omitempty"`
}

// LightPatch contains fields sent to PATCH /v1/lights/{id}.
type LightPatch struct {
	Name                *string              `json:"name,omitempty"`
	IsLightForceEnabled *bool                `json:"isLightForceEnabled,omitempty"`
	LightModeSettings   *LightModeSettings   `json:"lightModeSettings,omitempty"`
	LightDeviceSettings *LightDeviceSettings `json:"lightDeviceSettings,omitempty"`
}

// Chime represents a UniFi Protect smart chime from /v1/chimes.
type Chime struct {
	ID      string `json:"id"`
	MAC     string `json:"mac"`
	Name    string `json:"name"`
	Volume  int    `json:"volume"`
	Enabled bool   `json:"enabled"`
}

// ChimePatch contains fields sent to PATCH /v1/chimes/{id}.
type ChimePatch struct {
	Name    *string `json:"name,omitempty"`
	Volume  *int    `json:"volume,omitempty"`
	Enabled *bool   `json:"enabled,omitempty"`
}

// Sensor represents a UniFi Protect sensor from /v1/sensors.
type Sensor struct {
	ID   string `json:"id"`
	MAC  string `json:"mac"`
	Name string `json:"name"`
}

// SensorPatch contains fields sent to PATCH /v1/sensors/{id}.
type SensorPatch struct {
	Name *string `json:"name,omitempty"`
}

func (c *httpClient) ListCameras(ctx context.Context) ([]Camera, error) {
	return listResource[Camera](ctx, c, "/cameras")
}

func (c *httpClient) UpdateCamera(ctx context.Context, id string, patch CameraPatch) (*Camera, error) {
	return patchResource[Camera](ctx, c, "/cameras/"+id, patch)
}

func (c *httpClient) ListLights(ctx context.Context) ([]Light, error) {
	return listResource[Light](ctx, c, "/lights")
}

func (c *httpClient) UpdateLight(ctx context.Context, id string, patch LightPatch) (*Light, error) {
	return patchResource[Light](ctx, c, "/lights/"+id, patch)
}

func (c *httpClient) ListChimes(ctx context.Context) ([]Chime, error) {
	return listResource[Chime](ctx, c, "/chimes")
}

func (c *httpClient) UpdateChime(ctx context.Context, id string, patch ChimePatch) (*Chime, error) {
	return patchResource[Chime](ctx, c, "/chimes/"+id, patch)
}

func (c *httpClient) ListSensors(ctx context.Context) ([]Sensor, error) {
	return listResource[Sensor](ctx, c, "/sensors")
}

func (c *httpClient) UpdateSensor(ctx context.Context, id string, patch SensorPatch) (*Sensor, error) {
	return patchResource[Sensor](ctx, c, "/sensors/"+id, patch)
}

func listResource[T any](ctx context.Context, c *httpClient, path string) ([]T, error) {
	var out []T
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func patchResource[T any](ctx context.Context, c *httpClient, path string, body any) (*T, error) {
	var out T
	if err := c.doJSON(ctx, http.MethodPatch, path, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *httpClient) doJSON(ctx context.Context, method, path string, reqBody, dst any) (retErr error) {
	var bodyReader io.Reader
	if reqBody != nil {
		if data, err := json.Marshal(reqBody); err == nil {
			bodyReader = bytes.NewReader(data)
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("X-Api-Key", c.apiKey)
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, resp.Body.Close()) }()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("protect %s %s: status %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}
