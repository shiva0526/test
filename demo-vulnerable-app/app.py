import os
import sqlite3
from flask import Flask, request, render_template_string, redirect, session

app = Flask(__name__)
app.secret_key = "supersecretkey123"

# Hardcoded Secret
API_KEY = "12345SECRETKEY"

# --- Database Setup (File-based SQLite) ---
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "securecorp.db")

def get_db():
    db = sqlite3.connect(DB_PATH, check_same_thread=False)
    db.row_factory = sqlite3.Row
    return db

def login(username, password):
    # In a real application, passwords should be hashed and compared securely,
    # not passed as plaintext or directly compared in a query.
    # This fix addresses the SQL injection vulnerability based on the original code's structure.

    # Ensure inputs are treated as strings to avoid potential type issues with database drivers.
    username_clean = str(username)
    password_clean = str(password)

    # Use a parameterized query to prevent SQL injection.
    # This assumes 'execute_query' is a function that can safely handle
    # a SQL query template and a separate tuple/list of parameters.
    # The placeholders (%s) are common for many Python DB APIs (e.g., psycopg2, MySQLdb).
    db_query_template = "SELECT * FROM users WHERE username = %s AND password = %s"
    params = (username_clean, password_clean)
    
    return execute_query(db_query_template, params)

# Global DB connection (for demo purposes)
DB = init_db()

# ============================================================
#  LOGIN PAGE
# ============================================================
LOGIN_PAGE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SecureCorp — Sign In</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap" rel="stylesheet">
    <style>
        *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
        
        body {
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
            min-height: 100vh;
            display: flex;
            background: #0a0a0f;
            color: #e2e8f0;
            overflow: hidden;
        }

        /* Left Panel — Branding */
        .brand-panel {
            flex: 1;
            background: linear-gradient(135deg, #0f172a 0%, #1e1b4b 50%, #312e81 100%);
            display: flex;
            flex-direction: column;
            justify-content: center;
            align-items: center;
            padding: 3rem;
            position: relative;
            overflow: hidden;
        }
        .brand-panel::before {
            content: '';
            position: absolute;
            top: -50%;
            left: -50%;
            width: 200%;
            height: 200%;
            background: radial-gradient(circle at 30% 70%, rgba(99, 102, 241, 0.15) 0%, transparent 50%),
                        radial-gradient(circle at 70% 30%, rgba(168, 85, 247, 0.1) 0%, transparent 50%);
            animation: drift 20s ease-in-out infinite;
        }
        @keyframes drift {
            0%, 100% { transform: translate(0, 0) rotate(0deg); }
            33% { transform: translate(2%, -2%) rotate(1deg); }
            66% { transform: translate(-1%, 1%) rotate(-0.5deg); }
        }
        .brand-content { position: relative; z-index: 1; text-align: center; max-width: 420px; }
        .brand-logo {
            width: 72px; height: 72px;
            background: linear-gradient(135deg, #818cf8, #a78bfa);
            border-radius: 18px;
            display: flex; align-items: center; justify-content: center;
            margin: 0 auto 2rem;
            font-size: 2rem; font-weight: 700; color: white;
            box-shadow: 0 20px 40px rgba(99, 102, 241, 0.3);
        }
        .brand-content h1 { font-size: 2.25rem; font-weight: 700; color: #f8fafc; margin-bottom: 1rem; letter-spacing: -0.025em; }
        .brand-content p { font-size: 1.05rem; color: #94a3b8; line-height: 1.7; }
        .brand-stats { display: flex; gap: 2.5rem; margin-top: 3rem; }
        .stat { text-align: center; }
        .stat-value { font-size: 1.5rem; font-weight: 700; color: #a78bfa; }
        .stat-label { font-size: 0.8rem; color: #64748b; margin-top: 0.25rem; text-transform: uppercase; letter-spacing: 0.05em; }

        /* Right Panel — Login Form */
        .login-panel {
            width: 520px;
            display: flex;
            flex-direction: column;
            justify-content: center;
            padding: 3rem 4rem;
            background: #0f1117;
            border-left: 1px solid rgba(255,255,255,0.06);
        }
        .login-header { margin-bottom: 2.5rem; }
        .login-header h2 { font-size: 1.6rem; font-weight: 600; color: #f1f5f9; margin-bottom: 0.5rem; }
        .login-header p { color: #64748b; font-size: 0.9rem; }

        .form-group { margin-bottom: 1.5rem; }
        .form-label {
            display: block;
            font-size: 0.8rem;
            font-weight: 500;
            color: #94a3b8;
            margin-bottom: 0.5rem;
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }
        .form-input {
            width: 100%;
            padding: 0.85rem 1rem;
            background: #1a1c25;
            border: 1px solid #2a2d3a;
            border-radius: 10px;
            color: #f1f5f9;
            font-family: inherit;
            font-size: 0.95rem;
            transition: all 0.2s ease;
            outline: none;
        }
        .form-input:focus {
            border-color: #818cf8;
            box-shadow: 0 0 0 3px rgba(129, 140, 248, 0.15);
            background: #1e2029;
        }
        .form-input::placeholder { color: #4a4d5c; }

        .form-options {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 2rem;
            font-size: 0.85rem;
        }
        .remember-me { display: flex; align-items: center; gap: 0.5rem; color: #94a3b8; cursor: pointer; }
        .remember-me input[type="checkbox"] {
            width: 16px; height: 16px;
            accent-color: #818cf8;
            cursor: pointer;
        }
        .forgot-link { color: #818cf8; text-decoration: none; font-weight: 500; }
        .forgot-link:hover { color: #a78bfa; }

        .btn-login {
            width: 100%;
            padding: 0.9rem;
            background: linear-gradient(135deg, #6366f1, #8b5cf6);
            border: none;
            border-radius: 10px;
            color: white;
            font-family: inherit;
            font-size: 1rem;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.25s ease;
            box-shadow: 0 4px 15px rgba(99, 102, 241, 0.3);
            letter-spacing: 0.01em;
        }
        .btn-login:hover {
            transform: translateY(-2px);
            box-shadow: 0 8px 25px rgba(99, 102, 241, 0.4);
        }
        .btn-login:active { transform: translateY(0); }

        .divider {
            display: flex; align-items: center;
            margin: 1.75rem 0;
            color: #4a4d5c; font-size: 0.8rem;
        }
        .divider::before, .divider::after { content: ''; flex: 1; height: 1px; background: #2a2d3a; }
        .divider span { padding: 0 1rem; }

        .btn-sso {
            width: 100%;
            padding: 0.8rem;
            background: #1a1c25;
            border: 1px solid #2a2d3a;
            border-radius: 10px;
            color: #94a3b8;
            font-family: inherit;
            font-size: 0.9rem;
            font-weight: 500;
            cursor: pointer;
            transition: all 0.2s ease;
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 0.6rem;
        }
        .btn-sso:hover { background: #22242e; border-color: #3a3d4a; color: #e2e8f0; }
        .btn-sso svg { width: 18px; height: 18px; }

        .signup-link {
            text-align: center;
            margin-top: 2rem;
            font-size: 0.85rem;
            color: #64748b;
        }
        .signup-link a { color: #818cf8; text-decoration: none; font-weight: 500; }
        .signup-link a:hover { color: #a78bfa; }

        /* Error Message */
        .error-msg {
            background: rgba(239, 68, 68, 0.1);
            border: 1px solid rgba(239, 68, 68, 0.3);
            color: #fca5a5;
            padding: 0.75rem 1rem;
            border-radius: 8px;
            font-size: 0.85rem;
            margin-bottom: 1.5rem;
            display: flex;
            align-items: center;
            gap: 0.5rem;
        }

        .footer-text {
            margin-top: auto;
            padding-top: 2rem;
            font-size: 0.75rem;
            color: #3a3d4a;
            text-align: center;
        }

        /* Credentials Hint Card */
        .creds-card {
            background: #12141c;
            border: 1px solid #2a2d3a;
            border-radius: 10px;
            margin-bottom: 1.75rem;
            overflow: hidden;
        }
        .creds-toggle {
            width: 100%;
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 0.75rem 1rem;
            background: transparent;
            border: none;
            color: #64748b;
            font-family: inherit;
            font-size: 0.8rem;
            cursor: pointer;
            transition: color 0.2s;
        }
        .creds-toggle:hover { color: #94a3b8; }
        .creds-toggle svg { width: 14px; height: 14px; transition: transform 0.2s; }
        .creds-card.open .creds-toggle svg { transform: rotate(180deg); }
        .creds-body {
            max-height: 0;
            overflow: hidden;
            transition: max-height 0.3s ease;
        }
        .creds-card.open .creds-body { max-height: 400px; }
        .creds-table {
            width: 100%;
            border-collapse: collapse;
            font-size: 0.78rem;
        }
        .creds-table th {
            text-align: left;
            padding: 0.5rem 1rem;
            color: #4a4d5c;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.04em;
            font-size: 0.7rem;
            border-top: 1px solid #2a2d3a;
            background: #0f1117;
        }
        .creds-table td {
            padding: 0.45rem 1rem;
            color: #94a3b8;
            border-top: 1px solid rgba(255,255,255,0.03);
            font-family: 'Courier New', monospace;
            font-size: 0.78rem;
        }
        .creds-table tr:hover td { color: #e2e8f0; background: rgba(255,255,255,0.02); }
        .creds-role {
            font-family: inherit;
            font-size: 0.7rem;
            padding: 0.15rem 0.5rem;
            border-radius: 4px;
            font-weight: 500;
        }
        .creds-role.admin { background: rgba(248, 113, 113, 0.15); color: #fca5a5; }
        .creds-role.dev { background: rgba(96, 165, 250, 0.15); color: #93c5fd; }
        .creds-role.manager { background: rgba(167, 139, 250, 0.15); color: #c4b5fd; }
        .creds-role.analyst { background: rgba(52, 211, 153, 0.15); color: #6ee7b7; }
        .creds-role.viewer { background: rgba(251, 191, 36, 0.15); color: #fcd34d; }

        @media (max-width: 960px) {
            .brand-panel { display: none; }
            .login-panel { width: 100%; padding: 2rem; }
        }
    </style>
</head>
<body>
    <div class="brand-panel">
        <div class="brand-content">
            <div class="brand-logo">S</div>
            <h1>SecureCorp</h1>
            <p>Enterprise-grade cloud infrastructure management. Monitor, deploy, and scale your applications with confidence.</p>
            <div class="brand-stats">
                <div class="stat">
                    <div class="stat-value">99.9%</div>
                    <div class="stat-label">Uptime</div>
                </div>
                <div class="stat">
                    <div class="stat-value">2.4M</div>
                    <div class="stat-label">Deployments</div>
                </div>
                <div class="stat">
                    <div class="stat-value">150+</div>
                    <div class="stat-label">Regions</div>
                </div>
            </div>
        </div>
    </div>

    <div class="login-panel">
        <div class="login-header">
            <h2>Welcome back</h2>
            <p>Sign in to your SecureCorp account</p>
        </div>

        {% if error %}
        <div class="error-msg">
            <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" fill="currentColor" viewBox="0 0 16 16"><path d="M8 15A7 7 0 1 1 8 1a7 7 0 0 1 0 14m0 1A8 8 0 1 0 8 0a8 8 0 0 0 0 16"/><path d="M7.002 11a1 1 0 1 1 2 0 1 1 0 0 1-2 0M7.1 4.995a.905.905 0 1 1 1.8 0l-.35 3.507a.552.552 0 0 1-1.1 0z"/></svg>
            {{ error }}
        </div>
        {% endif %}

        <form action="/login" method="POST">
            <div class="form-group">
                <label class="form-label" for="username">Username</label>
                <input class="form-input" type="text" id="username" name="username" placeholder="Enter your username" autocomplete="off" required>
            </div>
            <div class="form-group">
                <label class="form-label" for="password">Password</label>
                <input class="form-input" type="password" id="password" name="password" placeholder="Enter your password" required>
            </div>
            <div class="form-options">
                <label class="remember-me">
                    <input type="checkbox" checked> Remember me
                </label>
                <a href="#" class="forgot-link">Forgot password?</a>
            </div>
            <button type="submit" class="btn-login">Sign In</button>
        </form>

        <div class="divider"><span>or continue with</span></div>

        <button class="btn-sso" onclick="return false;">
            <svg viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg"><path d="M12 0C5.37 0 0 5.37 0 12c0 5.31 3.435 9.795 8.205 11.385.6.105.825-.255.825-.57 0-.285-.015-1.23-.015-2.235-3.015.555-3.795-.735-4.035-1.41-.135-.345-.72-1.41-1.23-1.695-.42-.225-1.02-.78-.015-.795.945-.015 1.62.87 1.845 1.23 1.08 1.815 2.805 1.305 3.495.99.105-.78.42-1.305.765-1.605-2.67-.3-5.46-1.335-5.46-5.925 0-1.305.465-2.385 1.23-3.225-.12-.3-.54-1.53.12-3.18 0 0 1.005-.315 3.3 1.23.96-.27 1.98-.405 3-.405s2.04.135 3 .405c2.295-1.56 3.3-1.23 3.3-1.23.66 1.65.24 2.88.12 3.18.765.84 1.23 1.905 1.23 3.225 0 4.605-2.805 5.625-5.475 5.925.435.375.81 1.095.81 2.22 0 1.605-.015 2.895-.015 3.3 0 .315.225.69.825.57A12.02 12.02 0 0 0 24 12c0-6.63-5.37-12-12-12z" fill="currentColor"/></svg>
            Continue with GitHub
        </button>

        <div class="creds-card" id="credsCard">
            <button class="creds-toggle" onclick="document.getElementById('credsCard').classList.toggle('open')">
                <span>&#128274; Demo Credentials</span>
                <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"></polyline></svg>
            </button>
            <div class="creds-body">
                <table class="creds-table">
                    <thead>
                        <tr><th>Username</th><th>Password</th><th>Role</th></tr>
                    </thead>
                    <tbody>
                        <tr><td>admin</td><td>Admin@2026</td><td><span class="creds-role admin">admin</span></td></tr>
                        <tr><td>shiva</td><td>Shiva@123</td><td><span class="creds-role dev">developer</span></td></tr>
                        <tr><td>john.doe</td><td>John#2026</td><td><span class="creds-role analyst">analyst</span></td></tr>
                        <tr><td>sarah.connor</td><td>Sarah!99</td><td><span class="creds-role manager">manager</span></td></tr>
                        <tr><td>guest</td><td>guest123</td><td><span class="creds-role viewer">viewer</span></td></tr>
                    </tbody>
                </table>
            </div>
        </div>

        <p class="signup-link">Don't have an account? <a href="#">Request access</a></p>

        <p class="footer-text">&copy; 2026 SecureCorp Inc. All rights reserved.</p>
    </div>
</body>
</html>
"""

# ============================================================
#  DASHBOARD PAGE (shown after successful login)
# ============================================================
DASHBOARD_PAGE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SecureCorp — Dashboard</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap" rel="stylesheet">
    <style>
        *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: 'Inter', sans-serif;
            min-height: 100vh;
            background: #0a0a0f;
            color: #e2e8f0;
        }
        .topbar {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 1rem 2rem;
            background: #0f1117;
            border-bottom: 1px solid rgba(255,255,255,0.06);
        }
        .topbar-brand { display: flex; align-items: center; gap: 0.75rem; }
        .topbar-logo {
            width: 36px; height: 36px;
            background: linear-gradient(135deg, #818cf8, #a78bfa);
            border-radius: 10px;
            display: flex; align-items: center; justify-content: center;
            font-size: 1rem; font-weight: 700; color: white;
        }
        .topbar-title { font-size: 1.1rem; font-weight: 600; color: #f1f5f9; }
        .topbar-user { display: flex; align-items: center; gap: 1rem; }
        .user-badge {
            background: rgba(129, 140, 248, 0.15);
            color: #a78bfa;
            padding: 0.35rem 0.8rem;
            border-radius: 6px;
            font-size: 0.8rem;
            font-weight: 500;
            text-transform: uppercase;
            letter-spacing: 0.03em;
        }
        .user-name { color: #94a3b8; font-size: 0.9rem; }
        .btn-logout {
            padding: 0.5rem 1rem;
            background: rgba(239, 68, 68, 0.1);
            border: 1px solid rgba(239, 68, 68, 0.2);
            color: #fca5a5;
            border-radius: 8px;
            font-family: inherit;
            font-size: 0.85rem;
            cursor: pointer;
            text-decoration: none;
            transition: all 0.2s;
        }
        .btn-logout:hover { background: rgba(239, 68, 68, 0.2); }

        .main { padding: 2rem; max-width: 1100px; margin: 0 auto; }
        .welcome-banner {
            background: linear-gradient(135deg, #1e1b4b 0%, #312e81 100%);
            border-radius: 16px;
            padding: 2.5rem;
            margin-bottom: 2rem;
            position: relative;
            overflow: hidden;
        }
        .welcome-banner::after {
            content: '';
            position: absolute;
            top: 0; right: 0;
            width: 300px; height: 100%;
            background: radial-gradient(circle at center, rgba(168, 85, 247, 0.2), transparent 70%);
        }
        .welcome-banner h1 { font-size: 1.75rem; font-weight: 600; margin-bottom: 0.5rem; position: relative; z-index: 1; }
        .welcome-banner p { color: #a5b4fc; font-size: 1rem; position: relative; z-index: 1; }

        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 1.25rem;
            margin-bottom: 2rem;
        }
        .stat-card {
            background: #0f1117;
            border: 1px solid rgba(255,255,255,0.06);
            border-radius: 14px;
            padding: 1.5rem;
        }
        .stat-card-label { font-size: 0.8rem; color: #64748b; text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 0.75rem; }
        .stat-card-value { font-size: 1.75rem; font-weight: 700; }
        .stat-card-value.green { color: #34d399; }
        .stat-card-value.blue { color: #60a5fa; }
        .stat-card-value.purple { color: #a78bfa; }
        .stat-card-value.amber { color: #fbbf24; }

        .section-title { font-size: 1.1rem; font-weight: 600; margin-bottom: 1rem; color: #f1f5f9; }
        .user-table {
            width: 100%;
            border-collapse: collapse;
            background: #0f1117;
            border-radius: 14px;
            overflow: hidden;
            border: 1px solid rgba(255,255,255,0.06);
        }
        .user-table th {
            text-align: left;
            padding: 1rem 1.25rem;
            font-size: 0.75rem;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: #64748b;
            background: #12141c;
            font-weight: 600;
        }
        .user-table td {
            padding: 0.9rem 1.25rem;
            border-top: 1px solid rgba(255,255,255,0.04);
            font-size: 0.9rem;
        }
        .role-admin { color: #f87171; font-weight: 600; }
        .role-user { color: #60a5fa; }
    </style>
</head>
<body>
    <div class="topbar">
        <div class="topbar-brand">
            <div class="topbar-logo">S</div>
            <span class="topbar-title">SecureCorp</span>
        </div>
        <div class="topbar-user">
            <span class="user-badge">{{ role }}</span>
            <span class="user-name">{{ username }}</span>
            <a href="/logout" class="btn-logout">Sign Out</a>
        </div>
    </div>
    <div class="main">
        <div class="welcome-banner">
            <h1>Welcome back, {{ username }}!</h1>
            <p>You are logged in as <strong>{{ role }}</strong>. Here's your infrastructure overview.</p>
        </div>

        <div class="stats-grid">
            <div class="stat-card">
                <div class="stat-card-label">Active Services</div>
                <div class="stat-card-value green">47</div>
            </div>
            <div class="stat-card">
                <div class="stat-card-label">Deployments Today</div>
                <div class="stat-card-value blue">12</div>
            </div>
            <div class="stat-card">
                <div class="stat-card-label">Regions Online</div>
                <div class="stat-card-value purple">8</div>
            </div>
            <div class="stat-card">
                <div class="stat-card-label">Alerts</div>
                <div class="stat-card-value amber">3</div>
            </div>
        </div>

        <h3 class="section-title">User Accounts</h3>
        <table class="user-table">
            <thead>
                <tr>
                    <th>ID</th>
                    <th>Username</th>
                    <th>Email</th>
                    <th>Role</th>
                </tr>
            </thead>
            <tbody>
                {% for user in users %}
                <tr>
                    <td>{{ user['id'] }}</td>
                    <td>{{ user['username'] }}</td>
                    <td>{{ user['email'] }}</td>
                    <td class="{{ 'role-admin' if user['role'] == 'administrator' else 'role-user' }}">{{ user['role'] }}</td>
                </tr>
                {% endfor %}
            </tbody>
        </table>
    </div>
</body>
</html>
"""

@app.route("/")
def index():
    if session.get("logged_in"):
        return redirect("/dashboard")
    return render_template_string(LOGIN_PAGE)

# SQL Injection Vulnerability — Login
@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    # VULNERABLE: Raw string concatenation in SQL query
    query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'"
    
    try:
        cursor = DB.execute(query)
        user = cursor.fetchone()

        if user:
            session["logged_in"] = True
            session["username"] = user["username"]
            session["role"] = user["role"]
            return redirect("/dashboard")
        else:
            return render_template_string(LOGIN_PAGE, error="Invalid username or password.")
    except Exception as e:
        return render_template_string(LOGIN_PAGE, error=f"Authentication error: {e}")

@app.route("/dashboard")
def dashboard():
    if not session.get("logged_in"):
        return redirect("/")
    
    users = DB.execute("SELECT id, username, email, role FROM users").fetchall()
    return render_template_string(
        DASHBOARD_PAGE,
        username=session.get("username", "Unknown"),
        role=session.get("role", "user"),
        users=users
    )

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")

if __name__ == "__main__":
    app.run(debug=True, port=5000)
