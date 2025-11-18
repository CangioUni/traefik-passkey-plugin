package traefik_passkey_plugin

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// Config holds the plugin configuration
type Config struct {
	Users          []User `json:"users"`
	RPDisplayName  string `json:"rpDisplayName"`
	RPID           string `json:"rpId"`
	RPOrigin       string `json:"rpOrigin"`
	CookieName     string `json:"cookieName,omitempty"`
	CookieDomain   string `json:"cookieDomain,omitempty"`
	SessionTimeout int    `json:"sessionTimeout,omitempty"` // in minutes
}

// User represents an authorized user with their passkey credentials
type User struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	DisplayName string       `json:"displayName"`
	Credentials []Credential `json:"credentials"`
}

// Credential represents a WebAuthn credential
type Credential struct {
	ID              string `json:"id"`
	PublicKey       string `json:"publicKey"`
	AttestationType string `json:"attestationType"`
	Authenticator   struct {
		AAGUID       string `json:"aaguid"`
		SignCount    uint32 `json:"signCount"`
		CloneWarning bool   `json:"cloneWarning"`
	} `json:"authenticator"`
}

// CreateConfig creates the default plugin configuration
func CreateConfig() *Config {
	return &Config{
		CookieName:     "traefik_passkey_session",
		SessionTimeout: 60, // 60 minutes default
	}
}

// PasskeyAuth holds the plugin state
type PasskeyAuth struct {
	next           http.Handler
	name           string
	config         *Config
	webAuthn       *webauthn.WebAuthn
	sessions       map[string]*sessionData
	challenges     map[string]*challengeData
}

type sessionData struct {
	UserID    string
	ExpiresAt time.Time
}

type challengeData struct {
	Challenge string
	UserID    string
	ExpiresAt time.Time
}

// New creates a new PasskeyAuth plugin
func New(ctx context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	if len(config.Users) == 0 {
		return nil, fmt.Errorf("no users configured")
	}

	if config.RPID == "" || config.RPOrigin == "" {
		return nil, fmt.Errorf("rpId and rpOrigin are required")
	}

	if config.RPDisplayName == "" {
		config.RPDisplayName = "Traefik Passkey Auth"
	}

	wconfig := &webauthn.Config{
		RPDisplayName: config.RPDisplayName,
		RPID:          config.RPID,
		RPOrigins:     []string{config.RPOrigin},
		// Timeout for authentication ceremonies
		Timeout: 60000, // 60 seconds
	}

	webAuthn, err := webauthn.New(wconfig)
	if err != nil {
		return nil, fmt.Errorf("failed to create WebAuthn: %w", err)
	}

	return &PasskeyAuth{
		next:       next,
		name:       name,
		config:     config,
		webAuthn:   webAuthn,
		sessions:   make(map[string]*sessionData),
		challenges: make(map[string]*challengeData),
	}, nil
}

func (p *PasskeyAuth) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	// Check for authentication endpoints
	if strings.HasPrefix(req.URL.Path, "/.auth/passkey/") {
		p.handleAuthEndpoint(rw, req)
		return
	}

	// Check if user is already authenticated
	cookie, err := req.Cookie(p.config.CookieName)
	if err == nil {
		if session, exists := p.sessions[cookie.Value]; exists {
			if time.Now().Before(session.ExpiresAt) {
				// Valid session, allow request
				p.next.ServeHTTP(rw, req)
				return
			}
			// Session expired, remove it
			delete(p.sessions, cookie.Value)
		}
	}

	// Not authenticated, return login page
	p.serveLoginPage(rw, req)
}

func (p *PasskeyAuth) handleAuthEndpoint(rw http.ResponseWriter, req *http.Request) {
	path := strings.TrimPrefix(req.URL.Path, "/.auth/passkey/")

	switch path {
	case "begin":
		p.handleBeginAuthentication(rw, req)
	case "finish":
		p.handleFinishAuthentication(rw, req)
	case "logout":
		p.handleLogout(rw, req)
	default:
		http.NotFound(rw, req)
	}
}

func (p *PasskeyAuth) handleBeginAuthentication(rw http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		http.Error(rw, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var reqBody struct {
		Username string `json:"username"`
	}

	if err := json.NewDecoder(req.Body).Decode(&reqBody); err != nil {
		http.Error(rw, "Invalid request", http.StatusBadRequest)
		return
	}

	// Find user
	var user *User
	for i := range p.config.Users {
		if p.config.Users[i].Name == reqBody.Username || p.config.Users[i].ID == reqBody.Username {
			user = &p.config.Users[i]
			break
		}
	}

	if user == nil {
		http.Error(rw, "User not found", http.StatusUnauthorized)
		return
	}

	// Convert user to WebAuthn user
	webAuthnUser := &webAuthnUser{
		id:          []byte(user.ID),
		name:        user.Name,
		displayName: user.DisplayName,
		credentials: p.convertCredentials(user.Credentials),
	}

	// Generate authentication options
	options, sessionData, err := p.webAuthn.BeginLogin(webAuthnUser)
	if err != nil {
		http.Error(rw, "Failed to begin authentication", http.StatusInternalServerError)
		return
	}

	// Store challenge
	challengeID := generateRandomString(32)
	p.challenges[challengeID] = &challengeData{
		Challenge: base64.RawURLEncoding.EncodeToString(sessionData.Challenge),
		UserID:    user.ID,
		ExpiresAt: time.Now().Add(5 * time.Minute),
	}

	// Clean up old challenges
	p.cleanupChallenges()

	// Return options with challenge ID
	response := map[string]interface{}{
		"challengeId": challengeID,
		"options":     options,
	}

	rw.Header().Set("Content-Type", "application/json")
	json.NewEncoder(rw).Encode(response)
}

func (p *PasskeyAuth) handleFinishAuthentication(rw http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		http.Error(rw, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var reqBody struct {
		ChallengeID string                                `json:"challengeId"`
		Response    protocol.CredentialAssertionResponse `json:"response"`
	}

	if err := json.NewDecoder(req.Body).Decode(&reqBody); err != nil {
		http.Error(rw, "Invalid request", http.StatusBadRequest)
		return
	}

	// Get challenge data
	challenge, exists := p.challenges[reqBody.ChallengeID]
	if !exists || time.Now().After(challenge.ExpiresAt) {
		http.Error(rw, "Invalid or expired challenge", http.StatusUnauthorized)
		return
	}

	// Find user
	var user *User
	for i := range p.config.Users {
		if p.config.Users[i].ID == challenge.UserID {
			user = &p.config.Users[i]
			break
		}
	}

	if user == nil {
		http.Error(rw, "User not found", http.StatusUnauthorized)
		return
	}

	// Convert user to WebAuthn user
	webAuthnUser := &webAuthnUser{
		id:          []byte(user.ID),
		name:        user.Name,
		displayName: user.DisplayName,
		credentials: p.convertCredentials(user.Credentials),
	}

	// Create session data for verification
	challengeBytes, _ := base64.RawURLEncoding.DecodeString(challenge.Challenge)
	sessionData := webauthn.SessionData{
		Challenge:            challengeBytes,
		UserID:               []byte(user.ID),
		AllowedCredentialIDs: p.getAllowedCredentialIDs(user.Credentials),
		UserVerification:     protocol.VerificationPreferred,
	}

	// Verify the response
	_, err := p.webAuthn.ValidateLogin(webAuthnUser, sessionData, &reqBody.Response)
	if err != nil {
		http.Error(rw, "Authentication failed", http.StatusUnauthorized)
		return
	}

	// Authentication successful, create session
	sessionID := generateRandomString(32)
	p.sessions[sessionID] = &sessionData{
		UserID:    user.ID,
		ExpiresAt: time.Now().Add(time.Duration(p.config.SessionTimeout) * time.Minute),
	}

	// Remove used challenge
	delete(p.challenges, reqBody.ChallengeID)

	// Set cookie
	http.SetCookie(rw, &http.Cookie{
		Name:     p.config.CookieName,
		Value:    sessionID,
		Path:     "/",
		Domain:   p.config.CookieDomain,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   p.config.SessionTimeout * 60,
	})

	rw.Header().Set("Content-Type", "application/json")
	json.NewEncoder(rw).Encode(map[string]string{"status": "success"})
}

func (p *PasskeyAuth) handleLogout(rw http.ResponseWriter, req *http.Request) {
	cookie, err := req.Cookie(p.config.CookieName)
	if err == nil {
		delete(p.sessions, cookie.Value)
	}

	// Clear cookie
	http.SetCookie(rw, &http.Cookie{
		Name:     p.config.CookieName,
		Value:    "",
		Path:     "/",
		Domain:   p.config.CookieDomain,
		HttpOnly: true,
		Secure:   true,
		MaxAge:   -1,
	})

	http.Redirect(rw, req, "/", http.StatusFound)
}

func (p *PasskeyAuth) serveLoginPage(rw http.ResponseWriter, req *http.Request) {
	html := `<!DOCTYPE html>
<html>
<head>
    <title>Passkey Authentication</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <style>
        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
            display: flex;
            justify-content: center;
            align-items: center;
            min-height: 100vh;
            margin: 0;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        }
        .container {
            background: white;
            padding: 2rem;
            border-radius: 10px;
            box-shadow: 0 10px 25px rgba(0,0,0,0.2);
            width: 90%;
            max-width: 400px;
        }
        h1 {
            margin: 0 0 1.5rem 0;
            color: #333;
            font-size: 1.5rem;
            text-align: center;
        }
        input {
            width: 100%;
            padding: 0.75rem;
            margin-bottom: 1rem;
            border: 2px solid #ddd;
            border-radius: 5px;
            font-size: 1rem;
            box-sizing: border-box;
        }
        button {
            width: 100%;
            padding: 0.75rem;
            background: #667eea;
            color: white;
            border: none;
            border-radius: 5px;
            font-size: 1rem;
            cursor: pointer;
            transition: background 0.3s;
        }
        button:hover {
            background: #5568d3;
        }
        button:disabled {
            background: #ccc;
            cursor: not-allowed;
        }
        .error {
            color: #e74c3c;
            margin-top: 1rem;
            text-align: center;
        }
        .info {
            color: #666;
            font-size: 0.9rem;
            text-align: center;
            margin-top: 1rem;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>🔐 Passkey Authentication</h1>
        <form id="loginForm">
            <input type="text" id="username" placeholder="Username" required autofocus>
            <button type="submit" id="loginBtn">Authenticate with Passkey</button>
        </form>
        <div id="error" class="error"></div>
        <div class="info">Use your device's passkey to authenticate</div>
    </div>

    <script>
        const form = document.getElementById('loginForm');
        const usernameInput = document.getElementById('username');
        const loginBtn = document.getElementById('loginBtn');
        const errorDiv = document.getElementById('error');

        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            errorDiv.textContent = '';
            
            const username = usernameInput.value.trim();
            if (!username) return;

            loginBtn.disabled = true;
            loginBtn.textContent = 'Authenticating...';

            try {
                // Begin authentication
                const beginResp = await fetch('/.auth/passkey/begin', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ username })
                });

                if (!beginResp.ok) {
                    throw new Error('Authentication failed');
                }

                const { challengeId, options } = await beginResp.json();

                // Convert options for WebAuthn API
                options.challenge = base64ToArrayBuffer(options.challenge);
                options.allowCredentials = options.allowCredentials.map(cred => ({
                    ...cred,
                    id: base64ToArrayBuffer(cred.id)
                }));

                // Get credential from authenticator
                const credential = await navigator.credentials.get({ publicKey: options });

                // Prepare response
                const credentialResponse = {
                    id: credential.id,
                    rawId: arrayBufferToBase64(credential.rawId),
                    type: credential.type,
                    response: {
                        authenticatorData: arrayBufferToBase64(credential.response.authenticatorData),
                        clientDataJSON: arrayBufferToBase64(credential.response.clientDataJSON),
                        signature: arrayBufferToBase64(credential.response.signature),
                        userHandle: credential.response.userHandle ? arrayBufferToBase64(credential.response.userHandle) : null
                    }
                };

                // Finish authentication
                const finishResp = await fetch('/.auth/passkey/finish', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        challengeId,
                        response: credentialResponse
                    })
                });

                if (!finishResp.ok) {
                    throw new Error('Authentication verification failed');
                }

                // Success! Reload page
                window.location.reload();

            } catch (err) {
                console.error(err);
                errorDiv.textContent = err.message || 'Authentication failed. Please try again.';
                loginBtn.disabled = false;
                loginBtn.textContent = 'Authenticate with Passkey';
            }
        });

        function base64ToArrayBuffer(base64) {
            const binary = atob(base64.replace(/-/g, '+').replace(/_/g, '/'));
            const bytes = new Uint8Array(binary.length);
            for (let i = 0; i < binary.length; i++) {
                bytes[i] = binary.charCodeAt(i);
            }
            return bytes.buffer;
        }

        function arrayBufferToBase64(buffer) {
            const bytes = new Uint8Array(buffer);
            let binary = '';
            for (let i = 0; i < bytes.byteLength; i++) {
                binary += String.fromCharCode(bytes[i]);
            }
            return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
        }
    </script>
</body>
</html>`

	rw.Header().Set("Content-Type", "text/html")
	rw.WriteHeader(http.StatusUnauthorized)
	rw.Write([]byte(html))
}

func (p *PasskeyAuth) cleanupChallenges() {
	now := time.Now()
	for id, challenge := range p.challenges {
		if now.After(challenge.ExpiresAt) {
			delete(p.challenges, id)
		}
	}
}

func (p *PasskeyAuth) convertCredentials(creds []Credential) []webauthn.Credential {
	result := make([]webauthn.Credential, len(creds))
	for i, cred := range creds {
		pubKeyBytes, _ := base64.RawURLEncoding.DecodeString(cred.PublicKey)
		credIDBytes, _ := base64.RawURLEncoding.DecodeString(cred.ID)

		result[i] = webauthn.Credential{
			ID:              credIDBytes,
			PublicKey:       pubKeyBytes,
			AttestationType: cred.AttestationType,
			Authenticator: webauthn.Authenticator{
				AAGUID:       []byte(cred.Authenticator.AAGUID),
				SignCount:    cred.Authenticator.SignCount,
				CloneWarning: cred.Authenticator.CloneWarning,
			},
		}
	}
	return result
}

func (p *PasskeyAuth) getAllowedCredentialIDs(creds []Credential) [][]byte {
	result := make([][]byte, len(creds))
	for i, cred := range creds {
		credIDBytes, _ := base64.RawURLEncoding.DecodeString(cred.ID)
		result[i] = credIDBytes
	}
	return result
}

func generateRandomString(length int) string {
	bytes := make([]byte, length)
	rand.Read(bytes)
	return base64.RawURLEncoding.EncodeToString(bytes)
}

// webAuthnUser implements the webauthn.User interface
type webAuthnUser struct {
	id          []byte
	name        string
	displayName string
	credentials []webauthn.Credential
}

func (u *webAuthnUser) WebAuthnID() []byte {
	return u.id
}

func (u *webAuthnUser) WebAuthnName() string {
	return u.name
}

func (u *webAuthnUser) WebAuthnDisplayName() string {
	return u.displayName
}

func (u *webAuthnUser) WebAuthnIcon() string {
	return ""
}

func (u *webAuthnUser) WebAuthnCredentials() []webauthn.Credential {
	return u.credentials
}
