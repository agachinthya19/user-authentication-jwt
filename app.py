
from flask import Flask, request, jsonify, make_response, render_template_string
from flask_bcrypt import Bcrypt
import sqlite3
import jwt
import datetime
from functools import wraps

# Initialize Flask
app = Flask(__name__)
bcrypt = Bcrypt(app)

SECRET_KEY = "my_secret_key_123"


# ---------------- DATABASE ----------------

def get_db():
    con = sqlite3.connect("users.db")
    con.row_factory = sqlite3.Row
    return con


def create_table():
    con = get_db()

    con.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    """)

    con.commit()
    con.close()


create_table()


# ---------------- JWT AUTHENTICATION ----------------

def token_required(f):

    @wraps(f)
    def decorated(*args, **kwargs):

        token = request.cookies.get("token")

        if not token:
            return jsonify({"message": "Please login first"}), 401

        try:
            data = jwt.decode(
                token,
                SECRET_KEY,
                algorithms=["HS256"]
            )

            current_user = data["username"]

        except jwt.InvalidTokenError:
            return jsonify({"message": "Invalid or expired token"}), 401

        return f(current_user, *args, **kwargs)

    return decorated


# ---------------- HOME PAGE ----------------

@app.route("/")
def home():

    return render_template_string("""
    <!DOCTYPE html>
    <html>
    <head>
        <title>User Authentication</title>

        <style>
            body {
                font-family: Arial;
                background: #e8eaff;
                text-align: center;
                padding: 40px;
            }

            .container {
                background: white;
                padding: 30px;
                width: 320px;
                margin: auto;
                border-radius: 15px;
                box-shadow: 0 0 10px #aaa;
            }

            input {
                width: 90%;
                padding: 12px;
                margin: 10px 0;
                border: 1px solid #ccc;
                border-radius: 5px;
            }

            button {
                padding: 12px 25px;
                background: #6254df;
                color: white;
                border: none;
                border-radius: 5px;
                cursor: pointer;
            }

            button:hover {
                background: #493bc0;
            }

            hr {
                margin: 25px 0;
            }
        </style>
    </head>

    <body>

        <div class="container">

            <h2>🔐 User Authentication</h2>

            <h3>Register</h3>

            <input id="ruser" placeholder="Username">

            <input id="rpass" type="password"
                   placeholder="Password">

            <button onclick="register()">Register</button>

            <hr>

            <h3>Login</h3>

            <input id="luser" placeholder="Username">

            <input id="lpass" type="password"
                   placeholder="Password">

            <button onclick="login()">Login</button>

            <p id="msg"></p>

        </div>

        <script>

        async function register() {

            let username = document.getElementById("ruser").value;
            let password = document.getElementById("rpass").value;

            let res = await fetch("/api/auth/register", {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    username: username,
                    password: password
                })
            });

            let data = await res.json();

            document.getElementById("msg").innerText = data.message;
        }


        async function login() {

            let username = document.getElementById("luser").value;
            let password = document.getElementById("lpass").value;

            let res = await fetch("/api/auth/login", {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    username: username,
                    password: password
                })
            });

            let data = await res.json();

            if (res.ok) {
                window.location.href = "/dashboard";
            }
            else {
                document.getElementById("msg").innerText = data.message;
            }
        }

        </script>

    </body>
    </html>
    """)


# ---------------- REGISTRATION ----------------

@app.route("/api/auth/register", methods=["POST"])
def register():

    data = request.get_json(silent=True) or {}

    username = data.get("username", "").strip()
    password = data.get("password", "")

    if not username or not password:
        return jsonify({
            "message": "Enter username and password"
        }), 400

    if len(password) < 6:
        return jsonify({
            "message": "Password must be at least 6 characters"
        }), 400

    hashed_password = bcrypt.generate_password_hash(
        password
    ).decode("utf-8")

    try:

        con = get_db()

        con.execute(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            (username, hashed_password)
        )

        con.commit()
        con.close()

        return jsonify({
            "message": "Registration successful!"
        })

    except sqlite3.IntegrityError:

        return jsonify({
            "message": "Username already exists"
        }), 409


# ---------------- LOGIN ----------------

@app.route("/api/auth/login", methods=["POST"])
def login():

    data = request.get_json(silent=True) or {}

    username = data.get("username", "").strip()
    password = data.get("password", "")

    con = get_db()

    user = con.execute(
        "SELECT * FROM users WHERE username = ?",
        (username,)
    ).fetchone()

    con.close()

    if user and bcrypt.check_password_hash(
        user["password"], password
    ):

        token = jwt.encode(
            {
                "username": username,
                "exp": datetime.datetime.now(
                    datetime.timezone.utc
                ) + datetime.timedelta(hours=1)
            },
            SECRET_KEY,
            algorithm="HS256"
        )

        response = make_response(
            jsonify({"message": "Login successful!"})
        )

        response.set_cookie(
            "token",
            token,
            httponly=True,
            secure=False,
            samesite="Lax",
            max_age=3600
        )

        return response

    return jsonify({
        "message": "Invalid username or password"
    }), 401


# ---------------- DASHBOARD ----------------

@app.route("/dashboard")
@token_required
def dashboard(current_user):

    return render_template_string("""
    <!DOCTYPE html>
    <html>

    <head>
        <title>My Dashboard</title>

        <meta name="viewport"
              content="width=device-width, initial-scale=1">

        <style>

            * {
                box-sizing: border-box;
            }

            body {
                margin: 0;
                font-family: Arial, sans-serif;
                background: #f4f5fb;
                color: #222;
            }

            .sidebar {
                position: fixed;
                width: 230px;
                height: 100vh;
                background: #242653;
                color: white;
                padding: 25px;
            }

            .sidebar h2 {
                margin-bottom: 40px;
                color: #b9b5ff;
            }

            .sidebar p {
                padding: 12px;
                border-radius: 8px;
            }

            .sidebar p.active {
                background: #6254df;
            }

            .main {
                margin-left: 230px;
                padding: 35px;
            }

            .topbar {
                display: flex;
                justify-content: space-between;
                align-items: center;
                background: white;
                padding: 20px;
                border-radius: 12px;
                margin-bottom: 30px;
            }

            .welcome {
                background: linear-gradient(
                    135deg, #6254df, #8c78f5
                );
                color: white;
                padding: 35px;
                border-radius: 18px;
                margin-bottom: 30px;
            }

            .welcome h1 {
                margin-top: 0;
            }

            .cards {
                display: grid;
                grid-template-columns: repeat(2, 1fr);
                gap: 20px;
            }

            .card {
                background: white;
                padding: 25px;
                border-radius: 15px;
                box-shadow: 0 3px 12px rgba(0,0,0,0.05);
            }

            .card h3 {
                color: #6254df;
            }

            .status {
                color: #16864a;
                font-weight: bold;
            }

            button {
                background: #6254df;
                color: white;
                border: none;
                padding: 12px 20px;
                border-radius: 8px;
                cursor: pointer;
            }

            button:hover {
                background: #493bc0;
            }

            @media(max-width: 700px) {

                .sidebar {
                    position: relative;
                    width: 100%;
                    height: auto;
                }

                .sidebar h2 {
                    margin-bottom: 10px;
                }

                .main {
                    margin-left: 0;
                    padding: 15px;
                }

                .cards {
                    grid-template-columns: 1fr;
                }

                .topbar {
                    gap: 10px;
                    flex-wrap: wrap;
                }
            }

        </style>
    </head>

    <body>

        <div class="sidebar">

            <h2>🔐 Auth System</h2>

            <p class="active">🏠 Dashboard</p>

            <p>👤 Profile</p>

            <p>🛡️ Security</p>

        </div>


        <div class="main">

            <div class="topbar">

                <h2>Dashboard</h2>

                <button onclick="logout()">Logout</button>

            </div>


            <div class="welcome">

                <h1>Welcome {{ username }}!</h1>

                <p>
                    You have successfully logged into your account.
                </p>

                <p>
                    Your JWT authentication is working correctly.
                </p>

            </div>


            <div class="cards">

                <div class="card">

                    <h3>👤 User Profile</h3>

                    <p>
                        <b>Username:</b> {{ username }}
                    </p>

                    <p>
                        <b>Account:</b>
                        <span class="status">Active</span>
                    </p>

                </div>


                <div class="card">

                    <h3>🛡️ Security Status</h3>

                    <p>
                        <b>Authentication:</b>
                        <span class="status">Verified</span>
                    </p>

                    <p><b>Method:</b> JWT Token</p>

                    <p><b>Password:</b> Bcrypt Hashed</p>

                </div>


                <div class="card">

                    <h3>✅ Login Status</h3>

                    <p class="status">Login Successful</p>

                    <p>You are currently logged in.</p>

                </div>


                <div class="card">

                    <h3>🔒 Protected Page</h3>

                    <p>This page is accessible only after login.</p>

                    <p class="status">JWT Protection Enabled</p>

                </div>

            </div>

        </div>


        <script>

        async function logout() {

            await fetch("/logout", {
                method: "POST"
            });

            window.location.href = "/";
        }

        </script>

    </body>

    </html>
    """, username=current_user)


# ---------------- LOGOUT ----------------

@app.route("/logout", methods=["POST"])
def logout():

    response = make_response(
        jsonify({"message": "Logged out successfully"})
    )

    response.delete_cookie(
        "token",
        httponly=True,
        samesite="Lax"
    )

    return response


# ---------------- RUN APPLICATION ----------------

if __name__ == "__main__":
    app.run(debug=True)
