package protect_test

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dowhaus/unifisync/internal/protect"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type errBody struct{}

func (errBody) Read([]byte) (int, error) { return 0, errors.New("read boom") }
func (errBody) Close() error             { return nil }

func TestNewValidation(t *testing.T) {
	t.Parallel()
	if _, err := protect.New(protect.Config{APIKey: "k"}); err == nil {
		t.Fatal("expected missing url error")
	}
	if _, err := protect.New(protect.Config{URL: "https://unvr.dowhaus.com"}); err == nil {
		t.Fatal("expected missing key error")
	}
}

func TestProtectClientCRUD(t *testing.T) {
	t.Parallel()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "secret-key" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /proxy/protect/integration/v1/cameras":
			_, _ = io.WriteString(w, `[{"id":"c1","mac":"aa:bb:cc:dd:ee:01","name":"Front","micVolume":80}]`)
		case "PATCH /proxy/protect/integration/v1/cameras/c1":
			var p protect.CameraPatch
			if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
				t.Error(err)
				return
			}
			if err := json.NewEncoder(w).Encode(protect.Camera{ID: "c1", MAC: "aa:bb:cc:dd:ee:01", Name: *p.Name}); err != nil {
				t.Error(err)
			}
		case "GET /proxy/protect/integration/v1/lights":
			_, _ = io.WriteString(w, `[{"id":"l1","mac":"aa:bb:cc:dd:ee:02","name":"Driveway"}]`)
		case "PATCH /proxy/protect/integration/v1/lights/l1":
			_, _ = io.WriteString(w, `{"id":"l1","mac":"aa:bb:cc:dd:ee:02","name":"UpdatedLight"}`)
		case "GET /proxy/protect/integration/v1/chimes":
			_, _ = io.WriteString(w, `[{"id":"ch1","mac":"aa:bb:cc:dd:ee:03","name":"Hallway","volume":75,"enabled":true}]`)
		case "PATCH /proxy/protect/integration/v1/chimes/ch1":
			_, _ = io.WriteString(w, `{"id":"ch1","mac":"aa:bb:cc:dd:ee:03","name":"Hallway","volume":50,"enabled":true}`)
		case "GET /proxy/protect/integration/v1/sensors":
			_, _ = io.WriteString(w, `[{"id":"s1","mac":"aa:bb:cc:dd:ee:04","name":"Door"}]`)
		case "PATCH /proxy/protect/integration/v1/sensors/s1":
			_, _ = io.WriteString(w, `{"id":"s1","mac":"aa:bb:cc:dd:ee:04","name":"SideDoor"}`)
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c, err := protect.New(
		protect.Config{URL: srv.URL, APIKey: "secret-key", SkipVerifySSL: true},
		protect.WithHTTPClient(srv.Client()),
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	cams, err := c.ListCameras(t.Context())
	if err != nil || len(cams) != 1 || cams[0].Name != "Front" {
		t.Fatalf("ListCameras: %+v err=%v", cams, err)
	}
	cam, err := c.UpdateCamera(t.Context(), "c1", protect.CameraPatch{Name: new("Porch")})
	if err != nil || cam.Name != "Porch" {
		t.Fatalf("UpdateCamera: %+v err=%v", cam, err)
	}

	lights, err := c.ListLights(t.Context())
	if err != nil || len(lights) != 1 {
		t.Fatalf("ListLights: %+v err=%v", lights, err)
	}
	if _, err := c.UpdateLight(t.Context(), "l1", protect.LightPatch{Name: new("UpdatedLight")}); err != nil {
		t.Fatalf("UpdateLight: %v", err)
	}

	chimes, err := c.ListChimes(t.Context())
	if err != nil || len(chimes) != 1 {
		t.Fatalf("ListChimes: %+v err=%v", chimes, err)
	}
	if _, err := c.UpdateChime(t.Context(), "ch1", protect.ChimePatch{Volume: new(50)}); err != nil {
		t.Fatalf("UpdateChime: %v", err)
	}

	sensors, err := c.ListSensors(t.Context())
	if err != nil || len(sensors) != 1 {
		t.Fatalf("ListSensors: %+v err=%v", sensors, err)
	}
	if _, err := c.UpdateSensor(t.Context(), "s1", protect.SensorPatch{Name: new("SideDoor")}); err != nil {
		t.Fatalf("UpdateSensor: %v", err)
	}
}

func TestProtectClientErrors(t *testing.T) {
	t.Parallel()

	badURLClient, _ := protect.New(protect.Config{URL: "http://[::1]:bad", APIKey: "k"})
	if _, err := badURLClient.ListCameras(t.Context()); err == nil {
		t.Fatal("expected request build error for bad URL")
	}

	httpErrClient, _ := protect.New(
		protect.Config{URL: "https://unvr.dowhaus.com", APIKey: "k"},
		protect.WithHTTPClient(&http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return nil, errors.New("dial fail")
			}),
		}),
	)
	if _, err := httpErrClient.ListCameras(t.Context()); err == nil || !strings.Contains(err.Error(), "dial fail") {
		t.Fatalf("expected transport error, got %v", err)
	}

	readErrClient, _ := protect.New(
		protect.Config{URL: "https://unvr.dowhaus.com", APIKey: "k"},
		protect.WithHTTPClient(&http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: errBody{}}, nil
			}),
		}),
	)
	if _, err := readErrClient.ListCameras(t.Context()); err == nil {
		t.Fatal("expected read error")
	}

	statusErrClient, _ := protect.New(
		protect.Config{URL: "https://unvr.dowhaus.com", APIKey: "k"},
		protect.WithHTTPClient(&http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader("denied"))}, nil
			}),
		}),
	)
	if _, err := statusErrClient.UpdateCamera(t.Context(), "1", protect.CameraPatch{}); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected status error, got %v", err)
	}

	badJSONClient, _ := protect.New(
		protect.Config{URL: "https://unvr.dowhaus.com", APIKey: "k"},
		protect.WithHTTPClient(&http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("{bad"))}, nil
			}),
		}),
	)
	if _, err := badJSONClient.ListCameras(t.Context()); err == nil {
		t.Fatal("expected JSON decode error")
	}

	encodeErrClient, _ := protect.New(
		protect.Config{URL: "https://unvr.dowhaus.com", APIKey: "k"},
		protect.WithHTTPClient(&http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`[]`))}, nil
			}),
		}),
	)
	// Trigger json.Marshal error? Protect Patch types are pure concrete structs; also verify Patch non-empty response decoding cleanly.
	if _, err := encodeErrClient.ListSensors(t.Context()); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}
