package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/broist/check_agent/internal/auth"
	"github.com/broist/check_agent/internal/config"
	"github.com/broist/check_agent/internal/storage"
	"golang.org/x/crypto/bcrypt"
)

const mfaTestPassword = "mfa-test-password"

func newMFAApp(t *testing.T, store *storage.Store, secret string) *Server {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(mfaTestPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	app, err := New(config.Server{
		AdminPasswordHash: string(hash), SessionSecret: secret,
		SessionIdleTimeout: time.Minute, SessionMaxLifetime: time.Hour,
		PublicURL: "http://example.test/",
	}, store, &recordingMailer{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return app
}

func openMFAStore(t *testing.T) *storage.Store {
	t.Helper()
	store, err := storage.Open(filepath.Join(t.TempDir(), "mfa.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func serve(app *Server, method, target string, form url.Values, cookie *http.Cookie) *httptest.ResponseRecorder {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	request := httptest.NewRequest(method, "http://example.test"+target, body)
	if form != nil {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Origin", "http://example.test")
	}
	if cookie != nil {
		request.AddCookie(cookie)
	}
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	return response
}

func sessionCookie(t *testing.T, response *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	var found *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == auth.CookieName && cookie.MaxAge >= 0 && cookie.Value != "" {
			found = cookie
		}
	}
	if found == nil {
		t.Fatalf("no session cookie in response (status %d)", response.Code)
	}
	return found
}

func pendingSession(t *testing.T, app *Server, cookie *http.Cookie) auth.Session {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(cookie)
	session, ok := app.sessions.Get(request)
	if !ok {
		t.Fatal("session not found")
	}
	return session
}

func passwordStep(t *testing.T, app *Server, password string) *http.Cookie {
	t.Helper()
	response := serve(app, http.MethodPost, "/login", url.Values{"password": {password}}, nil)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/login/mfa" {
		t.Fatalf("password step: %d → %q", response.Code, response.Header().Get("Location"))
	}
	return sessionCookie(t, response)
}

func submitCode(app *Server, cookie *http.Cookie, csrf, code string) *httptest.ResponseRecorder {
	return serve(app, http.MethodPost, "/login/mfa", url.Values{"csrf_token": {csrf}, "code": {code}}, cookie)
}

// fullLogin performs password + authenticator setup (or code) and returns the
// authenticated session cookie; it works for a fresh and an enrolled store.
func fullLogin(t *testing.T, app *Server, password string) *http.Cookie {
	t.Helper()
	pending := passwordStep(t, app, password)
	if page := serve(app, http.MethodGet, "/login/mfa", nil, pending); page.Code != http.StatusOK {
		t.Fatalf("mfa page returned %d", page.Code)
	}
	session := pendingSession(t, app, pending)
	secret := session.EnrollSecret
	step := auth.TOTPStep(time.Now())
	if secret == "" {
		record, ok, err := app.store.AdminMFA(context.Background())
		if err != nil || !ok {
			t.Fatalf("no enrollment and no setup secret: %v", err)
		}
		if secret, err = auth.Unseal(app.cfg.SessionSecret, mfaSealPurpose, record.SealedSecret); err != nil {
			t.Fatal(err)
		}
		step = max(step, record.LastStep+1)
	}
	code, err := auth.TOTPCode(secret, step)
	if err != nil {
		t.Fatal(err)
	}
	response := submitCode(app, pending, session.CSRF, code)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/" {
		t.Fatalf("mfa step: %d → %q: %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	return sessionCookie(t, response)
}

func TestPasswordAloneDoesNotOpenDashboard(t *testing.T) {
	app := newMFAApp(t, openMFAStore(t), "0123456789abcdef0123456789abcdef")
	pending := passwordStep(t, app, mfaTestPassword)
	for _, target := range []string{"/", "/koltsegek", "/api/v1/dashboard", "/api/v1/history?agent_id=x&range=1h"} {
		if response := serve(app, http.MethodGet, target, nil, pending); response.Code != http.StatusSeeOther ||
			response.Header().Get("Location") != "/login" {
			t.Errorf("%s with a password-only session: %d → %q", target, response.Code, response.Header().Get("Location"))
		}
	}
	// The login page stays usable (to restart), the MFA page needs a pending session.
	if response := serve(app, http.MethodGet, "/login", nil, pending); response.Code != http.StatusOK {
		t.Errorf("login page with pending session: %d", response.Code)
	}
	if response := serve(app, http.MethodGet, "/login/mfa", nil, nil); response.Code != http.StatusSeeOther {
		t.Errorf("mfa page without session: %d", response.Code)
	}
	if response := serve(app, http.MethodPost, "/login", url.Values{"password": {"wrong-password"}}, nil); response.Code != http.StatusUnauthorized {
		t.Errorf("wrong password: %d", response.Code)
	}
}

func TestMFAEnrollmentThenLogin(t *testing.T) {
	store := openMFAStore(t)
	app := newMFAApp(t, store, "0123456789abcdef0123456789abcdef")
	pending := passwordStep(t, app, mfaTestPassword)

	page := serve(app, http.MethodGet, "/login/mfa", nil, pending)
	session := pendingSession(t, app, pending)
	if page.Code != http.StatusOK || session.EnrollSecret == "" ||
		!strings.Contains(page.Body.String(), "/login/mfa/qr.png") ||
		!strings.Contains(page.Body.String(), auth.FormatTOTPSecret(session.EnrollSecret)) {
		t.Fatalf("setup page: %d %q", page.Code, page.Body.String())
	}
	// Reloading the page keeps the same secret (the QR code must not change under the user).
	serve(app, http.MethodGet, "/login/mfa", nil, pending)
	if again := pendingSession(t, app, pending); again.EnrollSecret != session.EnrollSecret {
		t.Fatal("setup secret changed on reload")
	}
	qrResponse := serve(app, http.MethodGet, "/login/mfa/qr.png", nil, pending)
	if qrResponse.Code != http.StatusOK || qrResponse.Header().Get("Content-Type") != "image/png" ||
		!strings.HasPrefix(qrResponse.Body.String(), "\x89PNG") {
		t.Fatalf("qr: %d %q", qrResponse.Code, qrResponse.Header().Get("Content-Type"))
	}
	if response := serve(app, http.MethodGet, "/login/mfa/qr.png", nil, nil); response.Code != http.StatusNotFound {
		t.Fatalf("qr without session: %d", response.Code)
	}

	if response := submitCode(app, pending, "wrong-csrf", "123456"); response.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF: %d", response.Code)
	}
	if response := submitCode(app, pending, session.CSRF, "000000"); response.Code != http.StatusUnauthorized ||
		!strings.Contains(response.Body.String(), "Hibás vagy lejárt kód.") {
		t.Fatalf("wrong code: %d", response.Code)
	}
	if _, enrolled, _ := store.AdminMFA(context.Background()); enrolled {
		t.Fatal("wrong code enrolled the authenticator")
	}

	step := auth.TOTPStep(time.Now())
	code, _ := auth.TOTPCode(session.EnrollSecret, step)
	response := submitCode(app, pending, session.CSRF, code)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/" {
		t.Fatalf("setup code: %d %s", response.Code, response.Body.String())
	}
	full := sessionCookie(t, response)
	if full.Value == pending.Value {
		t.Fatal("session token not rotated after MFA")
	}
	if response := serve(app, http.MethodGet, "/koltsegek", nil, full); response.Code == http.StatusSeeOther {
		t.Fatal("authenticated session redirected to login")
	}
	if response := serve(app, http.MethodGet, "/", nil, pending); response.Code != http.StatusSeeOther {
		t.Fatal("old pending session still valid")
	}
	record, enrolled, err := store.AdminMFA(context.Background())
	if err != nil || !enrolled || record.LastStep != step || strings.Contains(record.SealedSecret, session.EnrollSecret) {
		t.Fatalf("enrollment %+v %v %v", record, enrolled, err)
	}

	// Next login: code form, no QR; the setup code cannot be replayed.
	second := passwordStep(t, app, mfaTestPassword)
	page = serve(app, http.MethodGet, "/login/mfa", nil, second)
	secondSession := pendingSession(t, app, second)
	if strings.Contains(page.Body.String(), "qr.png") || secondSession.EnrollSecret != "" {
		t.Fatal("enrolled admin is shown a setup page")
	}
	if response := serve(app, http.MethodGet, "/login/mfa/qr.png", nil, second); response.Code != http.StatusNotFound {
		t.Fatalf("qr after enrollment: %d", response.Code)
	}
	if response := submitCode(app, second, secondSession.CSRF, code); response.Code != http.StatusUnauthorized {
		t.Fatalf("replayed code: %d", response.Code)
	}
	next, _ := auth.TOTPCode(session.EnrollSecret, step+1)
	if response := submitCode(app, second, secondSession.CSRF, next); response.Code != http.StatusSeeOther {
		t.Fatalf("next code: %d %s", response.Code, response.Body.String())
	}

	// Lost phone: reset on the machine → the next login sets up a new one.
	if removed, err := store.ResetAdminMFA(context.Background()); err != nil || !removed {
		t.Fatalf("reset: %v %v", removed, err)
	}
	third := passwordStep(t, app, mfaTestPassword)
	serve(app, http.MethodGet, "/login/mfa", nil, third)
	if pendingSession(t, app, third).EnrollSecret == "" {
		t.Fatal("no setup after reset")
	}
}

func TestMFATooManyWrongCodesDropsSession(t *testing.T) {
	app := newMFAApp(t, openMFAStore(t), "0123456789abcdef0123456789abcdef")
	pending := passwordStep(t, app, mfaTestPassword)
	serve(app, http.MethodGet, "/login/mfa", nil, pending)
	csrf := pendingSession(t, app, pending).CSRF
	for i := 1; i < mfaMaxAttempts; i++ {
		if response := submitCode(app, pending, csrf, "000000"); response.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i, response.Code)
		}
	}
	response := submitCode(app, pending, csrf, "000000")
	if !strings.Contains(response.Body.String(), "Túl sok hibás kód.") {
		t.Fatalf("last attempt: %d %s", response.Code, response.Body.String())
	}
	if response := serve(app, http.MethodGet, "/login/mfa", nil, pending); response.Code != http.StatusSeeOther {
		t.Fatal("session survived too many wrong codes")
	}
}

func TestMFAChangedServerSecretIsReported(t *testing.T) {
	store := openMFAStore(t)
	fullLogin(t, newMFAApp(t, store, "0123456789abcdef0123456789abcdef"), mfaTestPassword)
	app := newMFAApp(t, store, "fedcba9876543210fedcba9876543210")
	pending := passwordStep(t, app, mfaTestPassword)
	serve(app, http.MethodGet, "/login/mfa", nil, pending)
	response := submitCode(app, pending, pendingSession(t, app, pending).CSRF, "123456")
	if response.Code != http.StatusInternalServerError || !strings.Contains(response.Body.String(), "reset-mfa") {
		t.Fatalf("unreadable secret: %d %s", response.Code, response.Body.String())
	}
}
