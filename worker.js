const crypto = require("crypto");
const jwt = require("jsonwebtoken");
const fs = require("fs");
const path = require("path");

// Runtime Data Directory & Files Setup (Mapped to Worker memory/ephemeral disk or fallback)
const DATA_DIR = path.join(process.cwd(), "data");
const USERS_FILE = path.join(DATA_DIR, "users.json");
const APPS_FILE = path.join(DATA_DIR, "oauth-apps.json");
const SECRET_FILE = path.join(DATA_DIR, "oauth-secret.key");
const REVOKED_TOKENS_FILE = path.join(DATA_DIR, "revoked-tokens.json");

try {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  for (const [filePath, defaultContent] of [
    [USERS_FILE, "[]"],
    [APPS_FILE, "[]"],
    [REVOKED_TOKENS_FILE, "[]"],
  ]) {
    if (!fs.existsSync(filePath)) fs.writeFileSync(filePath, defaultContent);
  }
} catch {
  // Fallback if filesystem access is restricted in worker isolate
}

// OAuth Secret Key Setup
let OAUTH_SECRET;
try {
  if (fs.existsSync(SECRET_FILE)) {
    OAUTH_SECRET = fs.readFileSync(SECRET_FILE, "utf8").trim();
  } else {
    OAUTH_SECRET = crypto.randomBytes(64).toString("hex");
    fs.writeFileSync(SECRET_FILE, OAUTH_SECRET);
  }
} catch {
  OAUTH_SECRET = "vpn_secure_fallback_jwt_secret_key_2026_salt";
}

const ALGORITHM = "HS256";
const device_codes = {};

// VPN State & Data Store
let vpn_connection_state = {
  status: "disconnected",
  currentServer: null,
  assignedIp: null,
  connectedAt: null,
};
const vpn_history = [];

const vpn_servers = [
  { id: "us-01", country: "United States", flag: "🇺🇸", load: "45%" },
  { id: "uk-01", country: "United Kingdom", flag: "🇬🇧", load: "30%" },
  { id: "ca-01", country: "Canada", flag: "🇨🇦", load: "20%" },
  { id: "de-01", country: "Germany", flag: "🇩🇪", load: "65%" },
  { id: "jp-01", country: "Japan", flag: "🇯🇵", load: "50%" },
  { id: "au-01", country: "Australia", flag: "🇦🇺", load: "15%" },
  { id: "fr-01", country: "France", flag: "🇫🇷", load: "40%" },
  { id: "sg-01", country: "Singapore", flag: "🇸🇬", load: "55%" },
  { id: "br-01", country: "Brazil", flag: "🇧🇷", load: "25%" },
  { id: "in-01", country: "India", flag: "🇮🇳", load: "70%" },
];

const html_content = `
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Connect Account</title>
<style>
body { background: #111; color: #00ff66; font-family: monospace; padding: 25px; }
.container { max-width: 520px; margin: auto; background: #1b1b1b; padding: 25px; border-radius: 8px; }
h1, h2 { border-bottom: 1px solid #333; padding-bottom: 8px; }
input, button { width: 100%; box-sizing: border-box; padding: 12px; margin: 6px 0; background: #222; color: white; border: 1px solid #444; font-family: monospace; }
button { background: #0088cc; cursor: pointer; font-weight: bold; }
button:hover { background: #00aaff; }
hr { border: 0; border-top: 1px solid #333; margin: 25px 0; }
</style>
</head>
<body>
<div class="container">
<h1>Connect Account</h1>
<p>Enter your device code to connect your account.</p>
<form method="POST" action="/login/device">
<input name="device_code" placeholder="Enter your device code" required>
<h2>Login</h2>
<input name="username" placeholder="Enter username" required>
<input type="password" name="password" placeholder="Enter password" required>
<button type="submit">Connect Account</button>
</form>
<hr>
<h2>Register Account</h2>
<form method="POST" action="/api/auth/register">
<input name="username" placeholder="Enter username" required>
<input type="password" name="password" placeholder="Enter password" required>
<button type="submit">Create Account</button>
</form>
</div>
</body>
</html>
`;

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    const headers = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Content-Type": "application/json"
    };

    if (method === "OPTIONS") {
      return new Response(null, { headers });
    }

    try {
      // 1. Health Check
      if (path === "/api/health" && method === "GET") {
        return new Response(JSON.stringify({ status: "ok", service: "vpn-oauth-server" }), { headers });
      }

      // 2. Device Pages
      if ((path === "/oauth/device" || path === "/login/device") && method === "GET") {
        return new Response(html_content, { headers: { "Content-Type": "text/html" } });
      }

      // 3. Device Code Initiation (@app.post("/oauth/device/code"))
      if (path === "/oauth/device/code" && method === "POST") {
        let clientId = null;
        try {
          const body = await request.json();
          clientId = body?.client_id || null;
        } catch { /* empty body allowed */ }

        const device_code_str = crypto.randomBytes(32).toString("hex");
        const user_code = generateDeviceCode();
        const expires_in = 600;

        device_codes[device_code_str] = {
          deviceCode: device_code_str,
          userCode: user_code,
          clientId: clientId,
          username: null,
          status: "pending",
          createdAt: Date.now(),
          expiresAt: Date.now() + (expires_in * 1000),
        };

        return new Response(JSON.stringify({
          device_code: device_code_str,
          user_code: user_code,
          verification_uri: "/oauth/device",
          verification_uri_complete: `${url.origin}/oauth/device?code=${user_code}`,
          expires_in: expires_in,
          interval: 5,
        }), { headers });
      }

      // 4. Register User
      if (path === "/api/auth/register" && method === "POST") {
        const body = await request.json();
        if (!body.username || !body.password || body.username.length < 3 || body.password.length < 8) {
          return new Response(JSON.stringify({ error: "invalid_registration", message: "Min length: username 3, password 8." }), { status: 400, headers });
        }

        const users = readJson(USERS_FILE);
        if (users.some(u => u.username === body.username)) {
          return new Response(JSON.stringify({ error: "username_already_exists" }), { status: 409, headers });
        }

        const new_user = {
          id: crypto.randomBytes(16).toString("hex"),
          username: body.username,
          passwordHash: hashPassword(body.password),
          createdAt: new Date().toISOString()
        };
        users.push(new_user);
        writeJson(USERS_FILE, users);

        return new Response(JSON.stringify({ status: "success", message: "Account created", username: body.username }), { status: 201, headers });
      }

      // 5. Login User
      if (path === "/api/auth/login" && method === "POST") {
        const body = await request.json();
        const users = readJson(USERS_FILE);
        const user = users.find(u => u.username === body.username);
        const hashed = hashPassword(body.password || "");

        if (!user || user.passwordHash !== hashed) {
          return new Response(JSON.stringify({ error: "invalid_credentials" }), { status: 401, headers });
        }

        const jti = crypto.randomBytes(32).toString("hex");
        const access_token = jwt.sign({ sub: user.id, username: user.username, jti }, OAUTH_SECRET, { algorithm: ALGORITHM, expiresIn: "1h" });

        return new Response(JSON.stringify({ access_token, token_type: "Bearer", expires_in: 3600 }), { headers });
      }

      // 6. Form Device Login Submission
      if (path === "/login/device" && method === "POST") {
        const formData = await request.formData();
        const device_code_input = formData.get("device_code");
        const username = formData.get("username");
        const password = formData.get("password");

        let device = null;
        for (const item of Object.values(device_codes)) {
          if (item.deviceCode === device_code_input || item.userCode === String(device_code_input).toUpperCase()) {
            device = item;
            break;
          }
        }

        if (!device || Date.now() > device.expiresAt) {
          return new Response("Invalid or expired device code.", { status: 400 });
        }

        const users = readJson(USERS_FILE);
        const user = users.find(u => u.username === username);
        if (!user || user.passwordHash !== hashPassword(password)) {
          return new Response("Invalid username or password.", { status: 401 });
        }

        device.status = "approved";
        device.username = username;
        return Response.redirect(`${url.origin}/login/device/success?device_code=${device.deviceCode}`, 303);
      }

      if (path === "/login/device/success" && method === "GET") {
        const device_code = url.searchParams.get("device_code");
        const device = device_codes[device_code];
        if (!device) {
          return new Response("Device code not found.", { status: 404 });
        }
        return new Response(`<!DOCTYPE html><html><head><title>Device Connected</title></head><body style="background:#111;color:#00ff66;font-family:monospace;padding:30px;"><div style="max-width:600px;margin:auto;background:#1b1b1b;padding:25px;"><h1>Device Connected</h1><p>Account successfully connected: <strong>${device.username}</strong></p></div></body></html>`, { headers: { "Content-Type": "text/html" } });
      }

      // 7. Token Exchange
      if (path === "/oauth2/token" && method === "POST") {
        const body = await request.json();
        if (!body.device_code) {
          return new Response(JSON.stringify({ error: "device_code_required" }), { status: 400, headers });
        }

        if (body.client_id) {
          const apps = readJson(APPS_FILE);
          const oauth_app = apps.find(app => app.client_id === body.client_id && app.client_secret === body.client_secret);
          if (!oauth_app) {
            return new Response(JSON.stringify({ error: "invalid_client" }), { status: 401, headers });
          }
        }

        const device = device_codes[body.device_code];
        if (!device) {
          return new Response(JSON.stringify({ error: "invalid_device_code" }), { status: 400, headers });
        }
        if (Date.now() > device.expiresAt) {
          delete device_codes[body.device_code];
          return new Response(JSON.stringify({ error: "expired_device_code" }), { status: 400, headers });
        }
        if (device.status === "pending") {
          return new Response(JSON.stringify({ error: "authorization_pending" }), { status: 428, headers });
        }
        if (device.status !== "approved") {
          return new Response(JSON.stringify({ error: "invalid_device_state" }), { status: 400, headers });
        }

        const jti = crypto.randomBytes(32).toString("hex");
        const access_token = jwt.sign({ sub: device.username, username: device.username, device_code: device.deviceCode, jti }, OAUTH_SECRET, { algorithm: ALGORITHM, expiresIn: "1h" });
        delete device_codes[body.device_code];

        return new Response(JSON.stringify({ access_token, token_type: "Bearer", expires_in: 3600 }), { headers });
      }

      // --- Protected Routes (Requires JWT Authentication) ---
      const authHeader = request.headers.get("Authorization");
      if (!authHeader || !authHeader.startsWith("Bearer ")) {
        return new Response(JSON.stringify({ error: "invalid_token", message: "Missing or invalid authorization header" }), { status: 401, headers });
      }

      const token = authHeader.split(" ")[1];
      let payload;
      try {
        payload = jwt.verify(token, OAUTH_SECRET, { algorithms: [ALGORITHM] });
      } catch {
        return new Response(JSON.stringify({ error: "invalid_token", message: "Invalid or expired access token" }), { status: 401, headers });
      }

      const jti = payload.jti;
      if (isTokenRevoked(jti)) {
        return new Response(JSON.stringify({ error: "invalid_token", message: "Token has been revoked" }), { status: 401, headers });
      }

      const user = payload;

      if (path === "/oauth/userinfo") {
        return new Response(JSON.stringify({ sub: user.username, username: user.username, active: true }), { headers });
      }

      if (path === "/api/whoami" || path === "/api/auth/me") {
        return new Response(JSON.stringify({ username: user.username, authenticated: true, token_type: "Bearer" }), { headers });
      }

      if (path === "/oauth/device/verify") {
        const code = url.searchParams.get("code") || null;
        return new Response(JSON.stringify({ valid: true, user_code: code }), { headers });
      }

      if (path === "/activate" && method === "POST") {
        return new Response(JSON.stringify({ status: "activated", username: user.username, timestamp: new Date().toISOString() }), { headers });
      }

      if (path === "/api/oauth/status") {
        return new Response(JSON.stringify({ authenticated: true, username: user.username, token_type: "Bearer", vpn_status: vpn_connection_state.status }), { headers });
      }

      // OAuth App Management
      if (path === "/api/oauth/apps" && method === "POST") {
        const body = await request.json();
        if (!body.name) {
          return new Response(JSON.stringify({ error: "application_name_required" }), { status: 400, headers });
        }
        const client_id = "client_" + crypto.randomBytes(16).toString("hex");
        const client_secret = "secret_" + crypto.randomBytes(32).toString("hex");
        const apps = readJson(APPS_FILE);

        const new_app = {
          id: crypto.randomBytes(16).toString("hex"),
          name: body.name,
          client_id,
          client_secret,
          redirect_uri: body.redirect_uri || null,
          user_id: user.sub,
          createdAt: new Date().toISOString()
        };
        apps.push(new_app);
        writeJson(APPS_FILE, apps);

        return new Response(JSON.stringify({ status: "success", ...new_app }), { status: 201, headers });
      }

      if (path === "/api/oauth/apps" && method === "GET") {
        const apps = readJson(APPS_FILE);
        const user_apps = apps.filter(app => app.user_id === user.sub || !app.user_id);
        return new Response(JSON.stringify({ success: true, apps: user_apps }), { headers });
      }

      if (path.startsWith("/api/oauth/apps/") && method === "DELETE") {
        const app_id = path.split("/").pop();
        let apps = readJson(APPS_FILE);
        const initial_length = apps.length;
        apps = apps.filter(app => app.id !== app_id);

        if (apps.length < initial_length) {
          writeJson(APPS_FILE, apps);
          return new Response(JSON.stringify({ status: "success", message: "Application deleted successfully" }), { headers });
        }
        return new Response(JSON.stringify({ error: "Application not found" }), { status: 404, headers });
      }

      // VPN Routes
      if (path === "/api/vpn/servers") {
        return new Response(JSON.stringify({ success: true, count: vpn_servers.length, servers: vpn_servers }), { headers });
      }

      if (path === "/api/vpn/countries") {
        const countries = vpn_servers.map(s => ({ country: s.country, flag: s.flag, serverId: s.id }));
        return new Response(JSON.stringify({ success: true, countries }), { headers });
      }

      if (path === "/api/vpn/connect" && method === "POST") {
        const body = await request.json().catch(() => ({}));
        const target_server = vpn_servers.find(s => s.id === (body.serverId || "us-01"));
        if (!target_server) {
          return new Response(JSON.stringify({ success: false, message: "VPN Server not found" }), { status: 404, headers });
        }

        const assigned_ip = generateVpnIp();
        const connected_at = new Date().toISOString();
        vpn_connection_state = {
          status: "connected",
          currentServer: target_server,
          assignedIp: assigned_ip,
          connectedAt: connected_at,
        };

        vpn_history.unshift({
          action: "CONNECTED",
          user: user.username,
          server: target_server.id,
          country: target_server.country,
          ip: assigned_ip,
          timestamp: connected_at,
        });

        return new Response(JSON.stringify({ success: true, message: `Connected to ${target_server.country} ${target_server.flag}`, connection: vpn_connection_state }), { headers });
      }

      if (path === "/api/vpn/disconnect" && method === "POST") {
        if (vpn_connection_state.status === "disconnected") {
          return new Response(JSON.stringify({ success: true, message: "VPN is already disconnected" }), { headers });
        }

        const prev_server = vpn_connection_state.currentServer;
        vpn_history.unshift({
          action: "DISCONNECTED",
          user: user.username,
          server: prev_server ? prev_server.id : null,
          timestamp: new Date().toISOString(),
        });
        vpn_connection_state = { status: "disconnected", currentServer: null, assignedIp: null, connectedAt: null };

        return new Response(JSON.stringify({ success: true, message: "VPN disconnected successfully", connection: vpn_connection_state }), { headers });
      }

      if (path === "/api/vpn/status") {
        return new Response(JSON.stringify({ success: true, connection: vpn_connection_state }), { headers });
      }

      if (path === "/api/vpn/history") {
        return new Response(JSON.stringify({ success: true, history: vpn_history }), { headers });
      }

      // Logout endpoint (@app.post("/api/auth/logout"))
      if (path === "/api/auth/logout" && method === "POST") {
        if (!jti) {
          return new Response(JSON.stringify({ error: "token_missing_jti" }), { status: 400, headers });
        }
        revokeToken(jti, user.exp);
        return new Response(JSON.stringify({ status: "success", message: "Logged out successfully" }), { headers });
      }

      return new Response(JSON.stringify({ error: "not_found" }), { status: 404, headers });

    } catch (err) {
      return new Response(JSON.stringify({ error: "server_error", message: err.message }), { status: 500, headers });
    }
  }
};

// Helper Functions
function readJson(file_path) {
  try {
    if (fs.existsSync(file_path)) {
      return JSON.parse(fs.readFileSync(file_path, "utf8"));
    }
  } catch {
    // fallback
  }
  return [];
}

function writeJson(file_path, data) {
  try {
    fs.writeFileSync(file_path, JSON.stringify(data, null, 2));
  } catch {
    // fallback
  }
}

function hashPassword(password) {
  return crypto.createHash("sha256").update(password).digest("hex");
}

function generateDeviceCode() {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  let result = "";
  const randomBytes = crypto.randomBytes(6);
  for (let i = 0; i < 6; i++) {
    result += alphabet.charAt(randomBytes[i] % alphabet.length);
  }
  return result;
}

function generateVpnIp() {
  const octet2 = Math.floor(Math.random() * 255);
  const octet3 = Math.floor(Math.random() * 255);
  const octet4 = Math.floor(Math.random() * 254) + 1;
  return `10.${octet2}.${octet3}.${octet4}`;
}

function isTokenRevoked(jti) {
  if (!jti) return false;
  const revoked = readJson(REVOKED_TOKENS_FILE);
  return revoked.some(item => item.jti === jti);
}

function revokeToken(jti, exp) {
  const revoked = readJson(REVOKED_TOKENS_FILE);
  if (revoked.some(item => item.jti === jti)) return;
  revoked.push({ jti, exp, revokedAt: new Date().toISOString() });
  writeJson(REVOKED_TOKENS_FILE, revoked);
}
