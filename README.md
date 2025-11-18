# Traefik Passkey Authentication Plugin

A Traefik middleware plugin that provides WebAuthn/FIDO2 passkey authentication. Users are authenticated using hardware security keys, biometrics, or other FIDO2-compatible authenticators.

## Features

- 🔐 **WebAuthn/FIDO2 Support**: Modern passwordless authentication
- 👤 **User Configuration**: Define authorized users in plugin configuration
- 🍪 **Session Management**: Cookie-based sessions with configurable timeout
- 🎨 **Built-in Login Page**: Clean, responsive authentication UI
- 🔒 **Secure**: HttpOnly, Secure cookies with SameSite protection

## Configuration

### Plugin Configuration

Add the plugin to your Traefik static configuration:

```yaml
# traefik.yml
experimental:
  plugins:
    passkey:
      moduleName: github.com/CangioUni/traefik-passkey-plugin
      version: v1.0.0
```

### Middleware Configuration

Configure the middleware in your dynamic configuration:

```yaml
# dynamic-config.yml
http:
  middlewares:
    passkey-auth:
      plugin:
        passkey:
          users:
            - id: "user-123"
              name: "john.doe"
              displayName: "John Doe"
              credentials:
                - id: "Y3JlZGVudGlhbC1pZA"  # Base64-encoded credential ID
                  publicKey: "pQECAyYgASFYIPr5..."  # Base64-encoded public key
                  attestationType: "none"
                  authenticator:
                    aaguid: "00000000-0000-0000-0000-000000000000"
                    signCount: 0
                    cloneWarning: false
            - id: "user-456"
              name: "jane.smith"
              displayName: "Jane Smith"
              credentials:
                - id: "YW5vdGhlci1jcmVkZW50aWFs"
                  publicKey: "pQECAyYgASFYIC3m..."
                  attestationType: "none"
                  authenticator:
                    aaguid: "00000000-0000-0000-0000-000000000000"
                    signCount: 0
                    cloneWarning: false
          rpDisplayName: "My Application"
          rpId: "example.com"
          rpOrigin: "https://example.com"
          cookieName: "traefik_passkey_session"
          cookieDomain: "example.com"
          sessionTimeout: 60  # minutes

  routers:
    my-router:
      rule: "Host(`example.com`)"
      service: my-service
      middlewares:
        - passkey-auth
      entryPoints:
        - websecure
      tls:
        certResolver: letsencrypt

  services:
    my-service:
      loadBalancer:
        servers:
          - url: "http://backend:8080"
```

## Configuration Parameters

| Parameter | Type | Required | Default | Description |
|-----------|------|----------|---------|-------------|
| `users` | array | ✅ | - | List of authorized users with their credentials |
| `users[].id` | string | ✅ | - | Unique user identifier |
| `users[].name` | string | ✅ | - | Username for login |
| `users[].displayName` | string | ✅ | - | User's display name |
| `users[].credentials` | array | ✅ | - | User's passkey credentials |
| `rpDisplayName` | string | ❌ | "Traefik Passkey Auth" | Relying party display name |
| `rpId` | string | ✅ | - | Relying party ID (domain) |
| `rpOrigin` | string | ✅ | - | Relying party origin (full URL) |
| `cookieName` | string | ❌ | "traefik_passkey_session" | Session cookie name |
| `cookieDomain` | string | ❌ | "" | Cookie domain |
| `sessionTimeout` | int | ❌ | 60 | Session timeout in minutes |

## Obtaining User Credentials

To add users to your configuration, you need their passkey credentials. Here's a simple registration page you can use:

```html
<!DOCTYPE html>
<html>
<head>
    <title>Register Passkey</title>
</head>
<body>
    <h1>Register Your Passkey</h1>
    <input type="text" id="username" placeholder="Username">
    <input type="text" id="displayName" placeholder="Display Name">
    <button onclick="register()">Register</button>
    <pre id="output"></pre>

    <script>
    async function register() {
        const username = document.getElementById('username').value;
        const displayName = document.getElementById('displayName').value;
        
        const userId = crypto.randomUUID();
        const challenge = new Uint8Array(32);
        crypto.getRandomValues(challenge);

        const publicKeyOptions = {
            challenge: challenge,
            rp: {
                name: "My Application",
                id: window.location.hostname
            },
            user: {
                id: new TextEncoder().encode(userId),
                name: username,
                displayName: displayName
            },
            pubKeyCredParams: [
                { alg: -7, type: "public-key" },  // ES256
                { alg: -257, type: "public-key" } // RS256
            ],
            authenticatorSelection: {
                authenticatorAttachment: "platform",
                userVerification: "required",
                residentKey: "required"
            },
            timeout: 60000,
            attestation: "none"
        };

        try {
            const credential = await navigator.credentials.create({
                publicKey: publicKeyOptions
            });

            const credentialId = arrayBufferToBase64(credential.rawId);
            
            // Extract public key from attestation object
            const attestationObject = credential.response.attestationObject;
            const publicKey = await extractPublicKey(attestationObject);

            const config = {
                id: userId,
                name: username,
                displayName: displayName,
                credentials: [{
                    id: credentialId,
                    publicKey: publicKey,
                    attestationType: "none",
                    authenticator: {
                        aaguid: "00000000-0000-0000-0000-000000000000",
                        signCount: 0,
                        cloneWarning: false
                    }
                }]
            };

            document.getElementById('output').textContent = 
                JSON.stringify(config, null, 2);
        } catch (err) {
            alert('Registration failed: ' + err.message);
        }
    }

    async function extractPublicKey(attestationObject) {
        // This is simplified - in production, properly parse CBOR
        const attestationBytes = new Uint8Array(attestationObject);
        // For now, return base64 of the attestation object
        // You'll need proper CBOR parsing for production
        return arrayBufferToBase64(attestationBytes);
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
```

## How It Works

1. **Unauthenticated Request**: When a user accesses a protected route without a valid session, they're shown a login page
2. **Authentication Flow**:
   - User enters their username
   - Plugin generates a WebAuthn challenge
   - User's authenticator (fingerprint, face recognition, security key) signs the challenge
   - Plugin verifies the signature against the configured public key
3. **Session Creation**: On successful authentication, a secure session cookie is created
4. **Protected Access**: Subsequent requests include the session cookie and are allowed through

## Security Considerations

1. **HTTPS Required**: Passkey authentication requires HTTPS in production
2. **Secure Cookies**: Cookies are marked as HttpOnly, Secure, and use SameSite=Lax
3. **Challenge Expiry**: Authentication challenges expire after 5 minutes
4. **Session Timeout**: Sessions expire based on the configured timeout
5. **RP ID/Origin**: Must match your domain exactly

## Endpoints

The plugin creates special authentication endpoints:

- `/.auth/passkey/begin` - Start authentication ceremony (POST)
- `/.auth/passkey/finish` - Complete authentication (POST)
- `/.auth/passkey/logout` - End session (GET/POST)

## Docker Compose Example

```yaml
version: '3.8'

services:
  traefik:
    image: traefik:v3.0
    command:
      - "--api.insecure=true"
      - "--providers.docker=true"
      - "--providers.file.directory=/config"
      - "--entrypoints.web.address=:80"
      - "--entrypoints.websecure.address=:443"
      - "--experimental.plugins.passkey.modulename=github.com/yourusername/traefik-passkey-plugin"
      - "--experimental.plugins.passkey.version=v1.0.0"
    ports:
      - "80:80"
      - "443:443"
      - "8080:8080"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - ./config:/config
      - ./certs:/certs

  app:
    image: nginx:alpine
    labels:
      - "traefik.enable=true"
      - "traefik.http.routers.app.rule=Host(`app.example.com`)"
      - "traefik.http.routers.app.entrypoints=websecure"
      - "traefik.http.routers.app.tls=true"
      - "traefik.http.routers.app.middlewares=passkey-auth"
```

## Troubleshooting

### "User not found" Error
- Verify the username matches the `name` or `id` field in your configuration
- Check for typos in the configuration

### Authentication Fails
- Ensure `rpId` matches your domain exactly (no protocol, no port)
- Verify `rpOrigin` includes the full URL with protocol
- Check that credentials were registered for the same domain
- Confirm the public key is correctly base64-encoded

### Session Not Persisting
- Ensure cookies are enabled in the browser
- Check `cookieDomain` matches your domain
- Verify you're using HTTPS (required in production)

## License

MIT License - See LICENSE file for details

## Contributing

Contributions are welcome! Please open an issue or submit a pull request.
