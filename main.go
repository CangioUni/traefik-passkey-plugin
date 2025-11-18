package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"log"
	"net/http"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
)

type User struct {
	ID          string
	Name        string
	DisplayName string
	Credentials []webauthn.Credential
}

var (
	web      *webauthn.WebAuthn
	users    = make(map[string]*User)
	sessions = make(map[string]*webauthn.SessionData)
)

func main() {
	var err error
	web, err = webauthn.New(&webauthn.Config{
		RPDisplayName: "Passkey Registration Tool",
		RPID:          "localhost",
		RPOrigins:     []string{"http://localhost:8090"},
	})
	if err != nil {
		log.Fatal(err)
	}

	http.HandleFunc("/", serveHome)
	http.HandleFunc("/register/begin", handleRegisterBegin)
	http.HandleFunc("/register/finish", handleRegisterFinish)

	fmt.Println("Registration tool running on http://localhost:8090")
	fmt.Println("Open this URL in your browser to register passkeys")
	log.Fatal(http.ListenAndServe(":8090", nil))
}

func serveHome(w http.ResponseWriter, r *http.Request) {
	tmpl := template.Must(template.New("home").Parse(`
<!DOCTYPE html>
<html>
<head>
    <title>Passkey Registration Tool</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <style>
        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            max-width: 800px;
            margin: 50px auto;
            padding: 20px;
            background: #f5f5f5;
        }
        .container {
            background: white;
            padding: 30px;
            border-radius: 10px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }
        h1 {
            color: #333;
            margin-bottom: 10px;
        }
        .subtitle {
            color: #666;
            margin-bottom: 30px;
        }
        .form-group {
            margin-bottom: 20px;
        }
        label {
            display: block;
            margin-bottom: 5px;
            color: #333;
            font-weight: 500;
        }
        input {
            width: 100%;
            padding: 10px;
            border: 2px solid #ddd;
            border-radius: 5px;
            font-size: 14px;
            box-sizing: border-box;
        }
        button {
            background: #667eea;
            color: white;
            border: none;
            padding: 12px 24px;
            border-radius: 5px;
            font-size: 16px;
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
        .output {
            margin-top: 30px;
            padding: 20px;
            background: #f8f9fa;
            border: 1px solid #dee2e6;
            border-radius: 5px;
            display: none;
        }
        .output.show {
            display: block;
        }
        pre {
            background: #2d2d2d;
            color: #f8f8f2;
            padding: 15px;
            border-radius: 5px;
            overflow-x: auto;
            font-size: 12px;
        }
        .success {
            color: #28a745;
            margin-bottom: 15px;
            font-weight: 500;
        }
        .error {
            color: #dc3545;
            margin-top: 10px;
        }
        .info-box {
            background: #e7f3ff;
            border-left: 4px solid #2196F3;
            padding: 15px;
            margin-bottom: 20px;
        }
        .info-box p {
            margin: 5px 0;
            color: #1976D2;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>🔐 Passkey Registration Tool</h1>
        <p class="subtitle">Register your passkey and generate Traefik configuration</p>
        
        <div class="info-box">
            <p><strong>Note:</strong> This tool helps you register passkeys and generate the configuration needed for the Traefik plugin.</p>
            <p>For production use, change the <code>rpId</code> and <code>rpOrigin</code> in the code to match your domain.</p>
        </div>

        <form id="registrationForm">
            <div class="form-group">
                <label for="username">Username</label>
                <input type="text" id="username" placeholder="john.doe" required>
            </div>
            <div class="form-group">
                <label for="displayName">Display Name</label>
                <input type="text" id="displayName" placeholder="John Doe" required>
            </div>
            <button type="submit" id="registerBtn">Register Passkey</button>
        </form>

        <div id="error" class="error"></div>

        <div id="output" class="output">
            <p class="success">✅ Passkey registered successfully!</p>
            <p><strong>Add this configuration to your Traefik middleware:</strong></p>
            <pre id="config"></pre>
        </div>
    </div>

    <script>
        const form = document.getElementById('registrationForm');
        const registerBtn = document.getElementById('registerBtn');
        const errorDiv = document.getElementById('error');
        const outputDiv = document.getElementById('output');
        const configPre = document.getElementById('config');

        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            errorDiv.textContent = '';
            outputDiv.classList.remove('show');

            const username = document.getElementById('username').value.trim();
            const displayName = document.getElementById('displayName').value.trim();

            if (!username || !displayName) return;

            registerBtn.disabled = true;
            registerBtn.textContent = 'Registering...';

            try {
                // Begin registration
                const beginResp = await fetch('/register/begin', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ username, displayName })
                });

                if (!beginResp.ok) {
                    throw new Error('Failed to begin registration');
                }

                const options = await beginResp.json();

                // Convert options for WebAuthn API
                options.publicKey.challenge = base64ToArrayBuffer(options.publicKey.challenge);
                options.publicKey.user.id = base64ToArrayBuffer(options.publicKey.user.id);

                // Create credential
                const credential = await navigator.credentials.create(options);

                // Prepare response
                const attestationResponse = {
                    id: credential.id,
                    rawId: arrayBufferToBase64(credential.rawId),
                    type: credential.type,
                    response: {
                        attestationObject: arrayBufferToBase64(credential.response.attestationObject),
                        clientDataJSON: arrayBufferToBase64(credential.response.clientDataJSON)
                    }
                };

                // Finish registration
                const finishResp = await fetch('/register/finish', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(attestationResponse)
                });

                if (!finishResp.ok) {
                    throw new Error('Failed to finish registration');
                }

                const config = await finishResp.json();

                // Display configuration
                configPre.textContent = JSON.stringify(config, null, 2);
                outputDiv.classList.add('show');

                // Reset form
                form.reset();

            } catch (err) {
                console.error(err);
                errorDiv.textContent = err.message || 'Registration failed. Please try again.';
            } finally {
                registerBtn.disabled = false;
                registerBtn.textContent = 'Register Passkey';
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
</html>
`))
	tmpl.Execute(w, nil)
}

func handleRegisterBegin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username    string `json:"username"`
		DisplayName string `json:"displayName"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}

	userID := uuid.New().String()
	user := &User{
		ID:          userID,
		Name:        req.Username,
		DisplayName: req.DisplayName,
		Credentials: []webauthn.Credential{},
	}

	options, session, err := web.BeginRegistration(user)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	users[userID] = user
	sessions[userID] = session

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(options)
}

func handleRegisterFinish(w http.ResponseWriter, r *http.Request) {
	response, err := protocol.ParseCredentialCreationResponseBody(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// Find user by trying all sessions
	var user *User
	var session *webauthn.SessionData
	for userID, sess := range sessions {
		user = users[userID]
		session = sess
		break
	}

	if user == nil {
		http.Error(w, "Session not found", http.StatusBadRequest)
		return
	}

	credential, err := web.CreateCredential(user, *session, response)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	user.Credentials = append(user.Credentials, *credential)

	// Generate configuration
	config := map[string]interface{}{
		"id":          user.ID,
		"name":        user.Name,
		"displayName": user.DisplayName,
		"credentials": []map[string]interface{}{
			{
				"id":              base64.RawURLEncoding.EncodeToString(credential.ID),
				"publicKey":       base64.RawURLEncoding.EncodeToString(credential.PublicKey),
				"attestationType": credential.AttestationType,
				"authenticator": map[string]interface{}{
					"aaguid":       base64.RawURLEncoding.EncodeToString(credential.Authenticator.AAGUID),
					"signCount":    credential.Authenticator.SignCount,
					"cloneWarning": credential.Authenticator.CloneWarning,
				},
			},
		},
	}

	// Clean up session
	delete(sessions, user.ID)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(config)
}

// Implement webauthn.User interface
func (u *User) WebAuthnID() []byte {
	return []byte(u.ID)
}

func (u *User) WebAuthnName() string {
	return u.Name
}

func (u *User) WebAuthnDisplayName() string {
	return u.DisplayName
}

func (u *User) WebAuthnIcon() string {
	return ""
}

func (u *User) WebAuthnCredentials() []webauthn.Credential {
	return u.Credentials
}
