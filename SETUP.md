# Traefik Passkey Plugin - Setup Guide

This guide walks you through setting up the Traefik Passkey authentication plugin.

## Prerequisites

- Traefik v3.0 or later
- HTTPS/TLS enabled (required for WebAuthn in production)
- A device with passkey support (biometrics, security key, etc.)
- Modern browser with WebAuthn support

## Important Limitations

This plugin uses a simplified WebAuthn implementation due to Traefik's plugin restrictions (standard library only). It's suitable for internal/development use but for production environments requiring full WebAuthn compliance, consider using external authentication services.

## Step 1: Register Your Passkey

### Using the Registration HTML Page

1. **Serve the registration page**:
   ```bash
   # For local testing
   cd /path/to/plugin
   python3 -m http.server 8080
   ```

2. **Open the page**:
   - Navigate to `http://localhost:8080/register.html`
   - For production, serve from your actual domain over HTTPS

3. **Register your passkey**:
   - Enter your username (e.g., `john.doe`)
   - Enter your display name (e.g., `John Doe`)
   - Enter the RP ID - this MUST match your domain:
     - For local testing: `localhost`
     - For production: `example.com` (your actual domain)
   - Click "Register Passkey"
   - Follow your device's prompts (fingerprint, Face ID, security key, etc.)

4. **Copy the configuration**:
   - The page will display a JSON object
   - Copy this entire object - you'll add it to your Traefik config

**Important**: The RP ID used during registration must exactly match the domain where you'll deploy the plugin. If they don't match, authentication will fail.

## Step 2: Configure the Plugin

### 2.1 Add Plugin to Traefik Static Configuration

Edit your `traefik.yml` (or command line arguments):

```yaml
# traefik.yml
experimental:
  plugins:
    passkey:
      moduleName: github.com/yourusername/traefik-passkey-plugin
      version: v1.0.0

# Other Traefik configuration...
entryPoints:
  web:
    address: ":80"
  websecure:
    address: ":443"

certificatesResolvers:
  letsencrypt:
    acme:
      email: your-email@example.com
      storage: /letsencrypt/acme.json
      httpChallenge:
        entryPoint: web
```

Or via command line:
```bash
traefik \
  --experimental.plugins.passkey.modulename=github.com/yourusername/traefik-passkey-plugin \
  --experimental.plugins.passkey.version=v1.0.0
```

### 2.2 Create Dynamic Configuration

Create a file `config/passkey-config.yml` with your middleware configuration:

```yaml
http:
  middlewares:
    passkey-auth:
      plugin:
        passkey:
          users:
            # Paste the user configuration from Step 1 here
            - id: "550e8400-e29b-41d4-a716-446655440000"
              name: "john.doe"
              displayName: "John Doe"
              credentials:
                - id: "YOUR_CREDENTIAL_ID_BASE64URL"
                  publicKey: "YOUR_ATTESTATION_OBJECT_BASE64URL"
                  signCount: 0
          
          # IMPORTANT: Change these to match your domain
          rpDisplayName: "My Application"
          rpId: "example.com"  # Your domain without protocol
          rpOrigin: "https://example.com"  # Full HTTPS URL
          
          cookieName: "traefik_passkey_session"
          cookieDomain: "example.com"
          sessionTimeout: 60
```

### 2.3 Apply Middleware to Routes

Apply the middleware to your routes either via labels (Docker) or file configuration:

**Docker Labels:**
```yaml
labels:
  - "traefik.http.routers.myapp.middlewares=passkey-auth@file"
```

**File Configuration:**
```yaml
http:
  routers:
    myapp:
      rule: "Host(`app.example.com`)"
      service: myapp-service
      middlewares:
        - passkey-auth
      entryPoints:
        - websecure
      tls:
        certResolver: letsencrypt
```

## Step 3: Deploy and Test

### 3.1 Create Docker Network (if using Docker)

```bash
docker network create traefik-public
```

### 3.2 Start Traefik

**Docker Compose:**
```bash
docker-compose up -d
```

**Binary:**
```bash
traefik --configFile=traefik.yml
```

### 3.3 Test Authentication

1. Navigate to your protected application (e.g., `https://app.example.com`)
2. You should see the passkey login page
3. Enter the username you registered (e.g., `john.doe`)
4. Click "Authenticate with Passkey"
5. Follow your device's authentication prompt
6. You should be redirected to your application

### 3.4 Verify Session

- After successful authentication, a session cookie is set
- The cookie is valid for the configured `sessionTimeout` (default 60 minutes)
- You can log out by visiting `https://app.example.com/.auth/passkey/logout`

## Step 4: Add More Users

To add more users:

1. Run the registration tool again for each user
2. Copy their configuration from the output
3. Add the user object to the `users` array in your configuration
4. Restart Traefik or wait for configuration reload

Example with multiple users:

```yaml
users:
  - id: "user-1-id"
    name: "john.doe"
    displayName: "John Doe"
    credentials:
      - id: "credential-1"
        publicKey: "attestation-1"
        signCount: 0
  
  - id: "user-2-id"
    name: "jane.smith"
    displayName: "Jane Smith"
    credentials:
      - id: "credential-2"
        publicKey: "attestation-2"
        signCount: 0
  
  - id: "user-3-id"
    name: "bob.wilson"
    displayName: "Bob Wilson"
    credentials:
      - id: "credential-3"
        publicKey: "attestation-3"
        signCount: 0
```

## Configuration Options Explained

| Option | Required | Description | Example |
|--------|----------|-------------|---------|
| `rpId` | Yes | Your domain name (no protocol) | `example.com` |
| `rpOrigin` | Yes | Full HTTPS URL of your site | `https://example.com` |
| `rpDisplayName` | No | Name shown during authentication | `My Application` |
| `cookieName` | No | Session cookie name | `traefik_passkey_session` |
| `cookieDomain` | No | Cookie domain | `example.com` |
| `sessionTimeout` | No | Session duration in minutes | `60` |

## Troubleshooting

### "Failed to begin authentication"

**Cause:** RP ID or Origin mismatch

**Solution:**
- Ensure `rpId` matches your domain exactly (no `www.`, no protocol)
- Ensure `rpOrigin` includes the full HTTPS URL
- The domain where you registered the passkey must match the domain you're authenticating on

### "User not found"

**Cause:** Username doesn't match configuration

**Solution:**
- Check that the username matches either the `name` or `id` field in your user configuration
- Usernames are case-sensitive

### Authentication succeeds but redirects back to login

**Cause:** Cookie not being set or read correctly

**Solution:**
- Ensure you're using HTTPS (cookies won't work over HTTP)
- Check `cookieDomain` matches your domain
- Verify browser accepts cookies from your domain

### "Invalid or expired challenge"

**Cause:** Challenge expired (5 minute timeout)

**Solution:**
- Complete authentication within 5 minutes of clicking the login button
- Refresh the page and try again

## Security Best Practices

1. **Always use HTTPS** - Passkeys require secure contexts
2. **Keep session timeout reasonable** - Default 60 minutes is good for most use cases
3. **Protect your configuration** - Keep credential data secure
4. **Regular audits** - Review authorized users periodically
5. **Monitor authentication logs** - Watch for suspicious activity
6. **Use strong RP IDs** - Match your actual domain exactly

## Advanced: Multiple Credentials per User

Users can have multiple passkeys (e.g., phone, security key, laptop). Register each device separately and add all credentials:

```yaml
users:
  - id: "user-1"
    name: "john.doe"
    displayName: "John Doe"
    credentials:
      # iPhone Face ID
      - id: "credential-1-id"
        publicKey: "attestation-1"
        signCount: 0
      
      # YubiKey
      - id: "credential-2-id"
        publicKey: "attestation-2"
        signCount: 0
      
      # Laptop fingerprint
      - id: "credential-3-id"
        publicKey: "attestation-3"
        signCount: 0
```

To add a new device:
1. Open the registration page from that device
2. Use the same username and RP ID
3. Complete registration
4. Add the new credential object to the user's credentials array
5. Reload Traefik configuration

## Next Steps

- Add more routes protected by passkey authentication
- Customize the login page HTML/CSS in the plugin
- Implement audit logging for authentication events
- Consider adding rate limiting to prevent brute force attempts

## Support

For issues and questions:
- Check the main README.md
- Review Traefik plugin documentation
- Open an issue on GitHub
