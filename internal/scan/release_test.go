package scan_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/entrepotproj/entrepot/internal/scan"
	"github.com/entrepotproj/entrepot/internal/testutil"
)

type release struct {
	ComponentID    string     `json:"componentId"`
	Repository     string     `json:"repository"`
	Name           string     `json:"name"`
	Version        string     `json:"version"`
	Reason         string     `json:"reason"`
	ExpiresAt      *time.Time `json:"expiresAt"`
	CreatedBy      string     `json:"createdBy"`
	ContentChanged bool       `json:"contentChanged"`
	Active         bool       `json:"active"`
}

func releaseComponent(t *testing.T, inst *testutil.Instance, id string, body map[string]any) release {
	t.Helper()
	var out release
	inst.JSON("PUT", "/components/"+id+"/release", body, http.StatusOK, &out)
	return out
}

func releaseOf(t *testing.T, inst *testutil.Instance, id string) *release {
	t.Helper()
	var s struct {
		Release *release `json:"release"`
	}
	inst.JSON("GET", "/components/"+id+"/scans", nil, http.StatusOK, &s)
	return s.Release
}

// An administrator releases a quarantined component: it downloads at once,
// keeps its scan verdict, and is blocked again when the release is revoked.
// Releases are admin-only, need a reason, and are audited.
func TestReleaseQuarantinedComponent(t *testing.T) {
	hook := newFakeWebhook(t, "s", func(scan.WebhookRequest) any { return criticalOr(false) })
	inst := newInst(t)
	createHook(t, inst, "av", hook)
	inst.CreateRepo("rel", "npm", "hosted", scanSettings([]string{"av"}, "quarantine", nil))
	startWorkers(t, inst)

	url := publishNPM(t, inst, "rel", "left-pad", "1.3.0", testutil.BootstrapToken)
	c := findComponent(t, inst, "rel", "left-pad", "1.3.0")
	waitState(t, inst, c.ID, "vulnerable")
	testutil.Expect(t, inst.Do("GET", url, testutil.BootstrapToken, nil), http.StatusForbidden)
	if r := releaseOf(t, inst, c.ID); r != nil {
		t.Fatalf("release before releasing: %+v", r)
	}

	// Only administrators, with a reason and a future expiry.
	dev := inst.Token("ci", "developer", "*")
	put := func(token, body string) *http.Response {
		return inst.Do("PUT", "/api/v1/components/"+c.ID+"/release", token, strings.NewReader(body), "Content-Type", "application/json")
	}
	testutil.Expect(t, put(dev, `{"reason":"needed"}`), http.StatusForbidden)
	testutil.Expect(t, inst.Do("DELETE", "/api/v1/components/"+c.ID+"/release", dev, nil), http.StatusForbidden)
	testutil.Expect(t, inst.Do("GET", "/api/v1/component-releases", dev, nil), http.StatusForbidden)
	testutil.Expect(t, put(testutil.BootstrapToken, `{"reason":"  "}`), http.StatusBadRequest)
	testutil.Expect(t, put(testutil.BootstrapToken, `{"reason":"x","expiresAt":"2020-01-01T00:00:00Z"}`), http.StatusBadRequest)
	testutil.Expect(t, inst.Do("PUT", "/api/v1/components/00000000-0000-0000-0000-000000000000/release", testutil.BootstrapToken,
		strings.NewReader(`{"reason":"x"}`), "Content-Type", "application/json"), http.StatusNotFound)
	testutil.Expect(t, inst.Do("PUT", "/api/v1/components/not-an-id/release", testutil.BootstrapToken,
		strings.NewReader(`{"reason":"x"}`), "Content-Type", "application/json"), http.StatusNotFound)
	testutil.Expect(t, inst.Do("DELETE", "/api/v1/components/"+c.ID+"/release", testutil.BootstrapToken, nil), http.StatusNotFound)
	testutil.Expect(t, inst.Do("GET", url, testutil.BootstrapToken, nil), http.StatusForbidden)

	expires := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second)
	r := releaseComponent(t, inst, c.ID, map[string]any{"reason": "false positive, vendor confirmed", "expiresAt": expires})
	if !r.Active || r.ContentChanged || r.Reason != "false positive, vendor confirmed" || r.Repository != "rel" ||
		r.Name != "left-pad" || r.Version != "1.3.0" || r.CreatedBy == "" || r.ExpiresAt == nil || !r.ExpiresAt.Equal(expires) {
		t.Fatalf("release: %+v", r)
	}
	testutil.Expect(t, inst.Do("GET", url, testutil.BootstrapToken, nil), http.StatusOK)
	// The verdict is unchanged; the release is shown with it.
	s := getScans(t, inst, c.ID)
	if s.ScanState != "vulnerable" || !s.Quarantined {
		t.Fatalf("scans: %+v", s)
	}
	if got := releaseOf(t, inst, c.ID); got == nil || !got.Active {
		t.Fatalf("scans release: %+v", got)
	}
	var list []release
	inst.JSON("GET", "/component-releases", nil, http.StatusOK, &list)
	if len(list) != 1 || list[0].ComponentID != c.ID || !list[0].Active {
		t.Fatalf("list: %+v", list)
	}

	// Releasing again replaces the release.
	r = releaseComponent(t, inst, c.ID, map[string]any{"reason": "until the fix ships"})
	if r.Reason != "until the fix ships" || r.ExpiresAt != nil {
		t.Fatalf("replaced release: %+v", r)
	}

	testutil.Expect(t, inst.Do("DELETE", "/api/v1/components/"+c.ID+"/release", testutil.BootstrapToken, nil), http.StatusNoContent)
	body := testutil.Expect(t, inst.Do("GET", url, testutil.BootstrapToken, nil), http.StatusForbidden)
	if !strings.Contains(body, "CVE-2099-1") {
		t.Fatalf("body: %s", body)
	}
	if r := releaseOf(t, inst, c.ID); r != nil {
		t.Fatalf("release after revoking: %+v", r)
	}

	var events []struct {
		Action  string         `json:"action"`
		Target  string         `json:"target"`
		Details map[string]any `json:"details"`
	}
	inst.JSON("GET", "/audit-events?action=component.release", nil, http.StatusOK, &events)
	actions := map[string]int{}
	for _, e := range events {
		if e.Target != "rel/left-pad@1.3.0" || e.Details["reason"] == "" {
			t.Fatalf("audit event: %+v", e)
		}
		actions[e.Action]++
	}
	if actions["component.release"] != 2 || actions["component.release.revoke"] != 1 {
		t.Fatalf("audit events: %+v", events)
	}
}

// A release allows components whose scan failed (blockOnError) and wakes
// downloads held for a scan that has not finished.
func TestReleaseFailedAndPendingComponents(t *testing.T) {
	gate := newReleaser(t)
	defer gate.release()
	broken := newFakeWebhook(t, "s", func(scan.WebhookRequest) any { return map[string]any{"error": "engine unavailable"} })
	slow := newFakeWebhook(t, "s", func(req scan.WebhookRequest) any { <-gate.ch; return cleanReport(req) })
	inst := newInst(t)
	createHook(t, inst, "broken", broken)
	createHook(t, inst, "slow", slow)
	inst.CreateRepo("rel-err", "npm", "hosted", scanSettings([]string{"broken"}, "quarantine",
		map[string]any{"blockUntilScanned": true, "blockOnError": true}))
	inst.CreateRepo("rel-held", "npm", "hosted", scanSettings([]string{"slow"}, "quarantine",
		map[string]any{"blockUntilScanned": true, "holdSeconds": 60}))
	startWorkers(t, inst)

	failed := publishNPM(t, inst, "rel-err", "left-pad", "1.3.0", testutil.BootstrapToken)
	cf := findComponent(t, inst, "rel-err", "left-pad", "1.3.0")
	waitFor(t, func() bool { return storedState(t, inst, cf.ID) == "error" })
	body := testutil.Expect(t, inst.Do("GET", failed, testutil.BootstrapToken, nil), http.StatusForbidden)
	if !strings.Contains(body, "could not be scanned") {
		t.Fatalf("body: %s", body)
	}
	releaseComponent(t, inst, cf.ID, map[string]any{"reason": "scanner outage"})
	testutil.Expect(t, inst.Do("GET", failed, testutil.BootstrapToken, nil), http.StatusOK)

	held := publishNPM(t, inst, "rel-held", "left-pad", "1.3.0", testutil.BootstrapToken)
	ch := findComponent(t, inst, "rel-held", "left-pad", "1.3.0")
	start := time.Now()
	resp := getAsync(inst, held)
	notYet(t, resp, 500*time.Millisecond)
	releaseComponent(t, inst, ch.ID, map[string]any{"reason": "urgent hotfix"})
	if r := await(t, resp); r.code != http.StatusOK {
		t.Fatalf("held download: %d %s", r.code, r.body)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("held download returned after %s, not when released", d)
	}
	// Still scanned.
	if s := getScans(t, inst, ch.ID); s.ScanState != "pending" || !outstanding(s, "slow") {
		t.Fatalf("scan: %s %+v", s.ScanState, s.Jobs)
	}
	gate.release()
	waitState(t, inst, ch.ID, "clean")
}

// A release covers the content it was made for: new content is gated again,
// and so is the component once the release expires.
func TestReleaseEndsWithContentChangeOrExpiry(t *testing.T) {
	inst, _ := newClamInst(t)
	settings := scanSettings([]string{"clam"}, "quarantine", map[string]any{"blockUntilScanned": true})
	settings["hosted"] = map[string]any{"allowRedeploy": true}
	inst.CreateRepo("rel-raw", "raw", "hosted", settings)
	startWorkers(t, inst)

	putRaw(t, inst, "rel-raw", "tools/setup.exe", "installer X-CLAMFAKE-PUA")
	c := findComponent(t, inst, "rel-raw", "tools/setup.exe", "")
	waitState(t, inst, c.ID, "vulnerable")
	url := "/repository/rel-raw/tools/setup.exe"
	testutil.Expect(t, inst.Do("GET", url, testutil.BootstrapToken, nil), http.StatusForbidden)
	releaseComponent(t, inst, c.ID, map[string]any{"reason": "signed vendor installer"})
	if b := testutil.Expect(t, inst.Do("GET", url, testutil.BootstrapToken, nil), http.StatusOK); b != "installer X-CLAMFAKE-PUA" {
		t.Fatalf("body: %s", b)
	}

	// Replaced content: the release no longer applies.
	putRaw(t, inst, "rel-raw", "tools/setup.exe", "other installer X-CLAMFAKE-PUA")
	testutil.Expect(t, inst.Do("GET", url, testutil.BootstrapToken, nil), http.StatusForbidden)
	if r := releaseOf(t, inst, c.ID); r == nil || r.Active || !r.ContentChanged {
		t.Fatalf("release after the content changed: %+v", r)
	}
	waitState(t, inst, c.ID, "vulnerable")
	testutil.Expect(t, inst.Do("GET", url, testutil.BootstrapToken, nil), http.StatusForbidden)

	// Released again (for the new content), then expired.
	releaseComponent(t, inst, c.ID, map[string]any{"reason": "signed vendor installer v2",
		"expiresAt": time.Now().Add(time.Hour)})
	testutil.Expect(t, inst.Do("GET", url, testutil.BootstrapToken, nil), http.StatusOK)
	if _, err := inst.App.Pool.Exec(context.Background(),
		`UPDATE component_releases SET expires_at = now() - interval '1 second' WHERE component_id=$1`, c.ID); err != nil {
		t.Fatal(err)
	}
	testutil.Expect(t, inst.Do("GET", url, testutil.BootstrapToken, nil), http.StatusForbidden)
	if r := releaseOf(t, inst, c.ID); r == nil || r.Active || r.ContentChanged {
		t.Fatalf("expired release: %+v", r)
	}
	var list []release
	inst.JSON("GET", "/component-releases", nil, http.StatusOK, &list)
	if len(list) != 1 || list[0].Active {
		t.Fatalf("list: %+v", list)
	}

	// Deleting the component deletes its release.
	inst.JSON("DELETE", "/components/"+c.ID, nil, http.StatusNoContent, nil)
	inst.JSON("GET", "/component-releases", nil, http.StatusOK, &list)
	if len(list) != 0 {
		t.Fatalf("list after deleting the component: %+v", list)
	}
}

// A released Docker tag can be pulled, by tag and by digest; other tags of
// the repository stay gated.
func TestReleaseDockerTag(t *testing.T) {
	inst, _ := newClamInst(t)
	inst.CreateRepo("rel-docker", "docker", "hosted", scanSettings([]string{"clam"}, "quarantine",
		map[string]any{"blockUntilScanned": true}))
	startWorkers(t, inst)

	evil := layerImage(t, "base", "dropper X-CLAMFAKE-MALWARE")
	for _, tag := range []string{"v1", "v2"} {
		if err := remote.Write(imageRef(t, inst, "rel-docker/team/app:"+tag), evil, adminAuth); err != nil {
			t.Fatalf("push: %v", err)
		}
	}
	c1 := findComponent(t, inst, "rel-docker", "team/app", "v1")
	c2 := findComponent(t, inst, "rel-docker", "team/app", "v2")
	waitState(t, inst, c1.ID, "vulnerable")
	waitState(t, inst, c2.ID, "vulnerable")
	digest, err := evil.Digest()
	if err != nil {
		t.Fatal(err)
	}
	manifest := func(ref string) *http.Response {
		return inst.Do("GET", "/v2/rel-docker/team/app/manifests/"+ref, testutil.BootstrapToken, nil)
	}
	testutil.Expect(t, manifest("v1"), http.StatusForbidden)

	r := releaseComponent(t, inst, c1.ID, map[string]any{"reason": "test fixture"})
	if r.Name != "team/app" || r.Version != "v1" {
		t.Fatalf("release: %+v", r)
	}
	testutil.Expect(t, manifest("v1"), http.StatusOK)
	testutil.Expect(t, manifest("v2"), http.StatusForbidden)
	// The digest is also tagged v2, which is not released.
	testutil.Expect(t, manifest(digest.String()), http.StatusForbidden)
	releaseComponent(t, inst, c2.ID, map[string]any{"reason": "test fixture"})
	testutil.Expect(t, manifest(digest.String()), http.StatusOK)

	var events []struct {
		Target string `json:"target"`
	}
	inst.JSON("GET", "/audit-events?action=component.release", nil, http.StatusOK, &events)
	raw, _ := json.Marshal(events)
	if !strings.Contains(string(raw), "rel-docker/team/app:v1") {
		t.Fatalf("audit events: %s", raw)
	}
}
