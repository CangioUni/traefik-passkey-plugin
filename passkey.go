package traefik_passkey_plugin

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"time"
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
	ID        string `json:"id"`        // Base64URL encoded credential ID
	PublicKey string `json:"publicKey"` // Base64URL encoded COSE public key
	SignCount uint32 `json:"signCount"` // Signature counter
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
	next       http.Handler
	name       string
	config     *Config
	sessions   map[string]*sessionData
	challenges map[string]*challengeData
}

type sessionData struct {
	UserID    string
	ExpiresAt time.Time
}

type challengeData struct {
	Challenge []byte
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

	return &PasskeyAuth{
		next:       next,
		name:       name,
		config:     config,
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

	// Generate challenge
	challenge := make([]byte, 32)
	rand.Read(challenge)

	// Build allowCredentials list
	allowCredentials := []map[string]interface{}{}
	for _, cred := range user.Credentials {
		allowCredentials = append(allowCredentials, map[string]interface{}{
			"type": "public-key",
			"id":   cred.ID,
		})
	}

	// Create options
	options := map[string]interface{}{
		"challenge":        base64.RawURLEncoding.EncodeToString(challenge),
		"timeout":          60000,
		"rpId":             p.config.RPID,
		"allowCredentials": allowCredentials,
		"userVerification": "preferred",
	}

	// Store challenge
	challengeID := generateRandomString(32)
	p.challenges[challengeID] = &challengeData{
		Challenge: challenge,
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
		ChallengeID string `json:"challengeId"`
		Response    struct {
			ID       string `json:"id"`
			RawID    string `json:"rawId"`
			Type     string `json:"type"`
			Response struct {
				AuthenticatorData string  `json:"authenticatorData"`
				ClientDataJSON    string  `json:"clientDataJSON"`
				Signature         string  `json:"signature"`
				UserHandle        *string `json:"userHandle"`
			} `json:"response"`
		} `json:"response"`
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
	var credential *Credential
	for i := range p.config.Users {
		if p.config.Users[i].ID == challenge.UserID {
			user = &p.config.Users[i]
			// Find the credential used
			for j := range user.Credentials {
				if user.Credentials[j].ID == reqBody.Response.ID {
					credential = &user.Credentials[j]
					break
				}
			}
			break
		}
	}

	if user == nil || credential == nil {
		http.Error(rw, "User or credential not found", http.StatusUnauthorized)
		return
	}

	// Decode the response components
	authData, err := base64.RawURLEncoding.DecodeString(reqBody.Response.Response.AuthenticatorData)
	if err != nil {
		http.Error(rw, "Invalid authenticator data", http.StatusBadRequest)
		return
	}

	clientDataJSON, err := base64.RawURLEncoding.DecodeString(reqBody.Response.Response.ClientDataJSON)
	if err != nil {
		http.Error(rw, "Invalid client data", http.StatusBadRequest)
		return
	}

	signature, err := base64.RawURLEncoding.DecodeString(reqBody.Response.Response.Signature)
	if err != nil {
		http.Error(rw, "Invalid signature", http.StatusBadRequest)
		return
	}

	// Verify client data contains correct challenge
	var clientData struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Origin    string `json:"origin"`
	}
	if err := json.Unmarshal(clientDataJSON, &clientData); err != nil {
		http.Error(rw, "Invalid client data JSON", http.StatusBadRequest)
		return
	}

	// Verify challenge matches
	expectedChallenge := base64.RawURLEncoding.EncodeToString(challenge.Challenge)
	if clientData.Challenge != expectedChallenge {
		http.Error(rw, "Challenge mismatch", http.StatusUnauthorized)
		return
	}

	// Verify origin
	if clientData.Origin != p.config.RPOrigin {
		http.Error(rw, "Origin mismatch", http.StatusUnauthorized)
		return
	}

	// Verify type
	if clientData.Type != "webauthn.get" {
		http.Error(rw, "Invalid ceremony type", http.StatusUnauthorized)
		return
	}

	// Verify RP ID hash in authenticator data
	rpIDHash := sha256.Sum256([]byte(p.config.RPID))
	if len(authData) < 37 || string(authData[0:32]) != string(rpIDHash[:]) {
		http.Error(rw, "RP ID hash mismatch", http.StatusUnauthorized)
		return
	}

	// Check user present flag (bit 0 of flags byte)
	flags := authData[32]
	if flags&0x01 == 0 {
		http.Error(rw, "User not present", http.StatusUnauthorized)
		return
	}

	// Verify signature
	clientDataHash := sha256.Sum256(clientDataJSON)
	signedData := append(authData, clientDataHash[:]...)

	if !p.verifySignature(credential.PublicKey, signedData, signature) {
		http.Error(rw, "Signature verification failed", http.StatusUnauthorized)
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

func (p *PasskeyAuth) verifySignature(publicKeyB64 string, signedData, signature []byte) bool {
	// Decode the COSE public key
	publicKeyBytes, err := base64.RawURLEncoding.DecodeString(publicKeyB64)
	if err != nil {
		return false
	}

	// Parse COSE key (simplified - assumes ES256)
	// In a full implementation, you'd parse the CBOR COSE key properly
	// For now, we'll extract the X and Y coordinates assuming ES256 (ECDSA P-256)
	
	// COSE key format for ES256:
	// We need to extract the X and Y coordinates from the COSE key
	// This is a simplified version - in production you'd need proper CBOR parsing
	
	if len(publicKeyBytes) < 64 {
		return false
	}

	// Extract X and Y coordinates (last 64 bytes typically)
	// This is simplified and may need adjustment based on actual COSE format
	xBytes := publicKeyBytes[len(publicKeyBytes)-64 : len(publicKeyBytes)-32]
	yBytes := publicKeyBytes[len(publicKeyBytes)-32:]

	x := new(big.Int).SetBytes(xBytes)
	y := new(big.Int).SetBytes(yBytes)

	pubKey := &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     x,
		Y:     y,
	}

	// Hash the signed data
	hash := sha256.Sum256(signedData)

	// Parse DER signature to get r and s
	r, s := parseECDSASignature(signature)
	if r == nil || s == nil {
		return false
	}

	// Verify the signature
	return ecdsa.Verify(pubKey, hash[:], r, s)
}

func parseECDSASignature(sig []byte) (*big.Int, *big.Int) {
	// Simple DER parsing for ECDSA signature
	// Format: 0x30 [total-length] 0x02 [r-length] [r] 0x02 [s-length] [s]
	if len(sig) < 8 || sig[0] != 0x30 {
		return nil, nil
	}

	// Skip the sequence tag and length
	pos := 2

	// Parse R
	if sig[pos] != 0x02 {
		return nil, nil
	}
	pos++
	rLen := int(sig[pos])
	pos++
	if pos+rLen > len(sig) {
		return nil, nil
	}
	r := new(big.Int).SetBytes(sig[pos : pos+rLen])
	pos += rLen

	// Parse S
	if pos >= len(sig) || sig[pos] != 0x02 {
		return nil, nil
	}
	pos++
	sLen := int(sig[pos])
	pos++
	if pos+sLen > len(sig) {
		return nil, nil
	}
	s := new(big.Int).SetBytes(sig[pos : pos+sLen])

	return r, s
}

func generateRandomString(length int) string {
	bytes := make([]byte, length)
	rand.Read(bytes)
	return base64.RawURLEncoding.EncodeToString(bytes)
}
