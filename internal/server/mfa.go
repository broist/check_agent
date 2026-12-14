package server

import (
	"crypto/subtle"
	"net/http"
	"net/url"
	"time"

	"github.com/broist/check_agent/internal/auth"
	"rsc.io/qr"
)

// The administrator login has two mandatory steps: the password, then a code
// from an authenticator app (TOTP). Until an authenticator is set up, the
// second step is the setup itself (QR code + first code), so the dashboard is
// never reachable with the password alone. A lost phone is handled on the
// machine: `monitorozo-server reset-mfa`.

const (
	mfaSealPurpose  = "admin-totp"
	mfaIssuer       = "Monitorozo"
	mfaMaxAttempts  = 5
	mfaFailureDelay = 250 * time.Millisecond
)

type mfaView struct {
	Enroll bool
	Secret string
	CSRF   string
	Error  string
}

func (s *Server) mfaAccount() string {
	if parsed, err := url.Parse(s.cfg.PublicURL); err == nil && parsed.Hostname() != "" {
		return "admin@" + parsed.Hostname()
	}
	return "admin"
}

func (s *Server) mfaPage(w http.ResponseWriter, r *http.Request) {
	session, ok := s.sessions.Get(r)
	if !ok || !session.MFAPending {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	ctx, cancel := contextWithTimeout(r, 5*time.Second)
	defer cancel()
	_, enrolled, err := s.store.AdminMFA(ctx)
	if err != nil {
		s.logger.Error("load admin mfa failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	view := mfaView{CSRF: session.CSRF}
	if !enrolled {
		secret := session.EnrollSecret
		if secret == "" {
			if secret, err = auth.GenerateTOTPSecret(); err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			s.sessions.Update(r, func(current *auth.Session) { current.EnrollSecret = secret })
		}
		view.Enroll, view.Secret = true, auth.FormatTOTPSecret(secret)
	}
	s.render(w, "mfa", view)
}

func (s *Server) mfaQR(w http.ResponseWriter, r *http.Request) {
	session, ok := s.sessions.Get(r)
	if !ok || !session.MFAPending || session.EnrollSecret == "" {
		http.NotFound(w, r)
		return
	}
	ctx, cancel := contextWithTimeout(r, 5*time.Second)
	defer cancel()
	if _, enrolled, err := s.store.AdminMFA(ctx); err != nil || enrolled {
		http.NotFound(w, r)
		return
	}
	code, err := qr.Encode(auth.TOTPURI(mfaIssuer, s.mfaAccount(), session.EnrollSecret), qr.M)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	code.Scale = 6
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(code.PNG())
}

func (s *Server) mfaVerify(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	if !s.mfaLimiter.Allow(ip) {
		http.Error(w, "túl sok próbálkozás, próbáld újra 15 perc múlva", http.StatusTooManyRequests)
		return
	}
	session, ok := s.sessions.Get(r)
	if !ok || !session.MFAPending {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
	if !s.validOrigin(r) || r.ParseForm() != nil ||
		subtle.ConstantTimeCompare([]byte(session.CSRF), []byte(r.FormValue("csrf_token"))) != 1 {
		http.Error(w, "érvénytelen CSRF token", http.StatusForbidden)
		return
	}
	ctx, cancel := contextWithTimeout(r, 5*time.Second)
	defer cancel()
	record, enrolled, err := s.store.AdminMFA(ctx)
	if err != nil {
		s.logger.Error("load admin mfa failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	now := time.Now()
	code := r.FormValue("code")
	view := mfaView{CSRF: session.CSRF, Enroll: !enrolled}
	accepted := false
	if enrolled {
		secret, err := auth.Unseal(s.cfg.SessionSecret, mfaSealPurpose, record.SealedSecret)
		if err != nil {
			s.logger.Error("admin mfa secret unreadable", "error", err)
			w.WriteHeader(http.StatusInternalServerError)
			view.Error = "A kétlépcsős azonosítás adatai nem olvashatók (megváltozott a session_secret?). " +
				"A gépen: sudo monitorozo-server reset-mfa, utána új beállítás."
			s.render(w, "mfa", view)
			return
		}
		if step, ok := auth.VerifyTOTP(secret, code, now, record.LastStep); ok {
			accepted, err = s.store.UseAdminMFAStep(ctx, step)
			if err != nil {
				s.logger.Error("store admin mfa step failed", "error", err)
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
		}
	} else if session.EnrollSecret != "" {
		view.Secret = auth.FormatTOTPSecret(session.EnrollSecret)
		if step, ok := auth.VerifyTOTP(session.EnrollSecret, code, now, 0); ok {
			sealed, err := auth.Seal(s.cfg.SessionSecret, mfaSealPurpose, session.EnrollSecret)
			if err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			created, err := s.store.EnrollAdminMFA(ctx, sealed, step, now)
			if err != nil {
				s.logger.Error("store admin mfa failed", "error", err)
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			if !created {
				// Another browser finished the setup meanwhile: this secret is void.
				s.sessions.Delete(w, r)
				w.WriteHeader(http.StatusConflict)
				s.render(w, "login", struct{ Error string }{
					Error: "Közben egy másik böngészőből már beállították a hitelesítő alkalmazást. Jelentkezz be újra."})
				return
			}
			s.logger.Info("admin mfa enrolled", "ip", ip)
			accepted = true
		}
	}
	if !accepted {
		time.Sleep(mfaFailureDelay)
		attempts := 0
		s.sessions.Update(r, func(current *auth.Session) { current.Attempts++; attempts = current.Attempts })
		if attempts >= mfaMaxAttempts {
			s.logger.Warn("admin mfa: too many wrong codes, session dropped", "ip", ip)
			s.sessions.Delete(w, r)
			w.WriteHeader(http.StatusUnauthorized)
			s.render(w, "login", struct{ Error string }{Error: "Túl sok hibás kód. Jelentkezz be újra."})
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		view.Error = "Hibás vagy lejárt kód."
		s.render(w, "mfa", view)
		return
	}
	// A fresh session token for the authenticated state (no fixation).
	s.sessions.Delete(w, r)
	if _, err := s.sessions.Create(w); err != nil {
		s.logger.Error("session creation failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.loginLimiter.Reset(ip)
	s.mfaLimiter.Reset(ip)
	s.logger.Info("admin login", "ip", ip)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
