"""
Flask Integration Example

This example shows how to integrate the MFA system into an existing Flask application.
"""
from flask import Flask, request, jsonify, session
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from functools import wraps
import requests

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key-here-change-in-production'

# MFA API base URL
MFA_API_URL = "http://localhost:8000"

# Flask-Login setup
login_manager = LoginManager()
login_manager.init_app(app)


class User(UserMixin):
    """User model for Flask-Login"""

    def __init__(self, user_id, username, email, mfa_enabled=False):
        self.id = user_id
        self.username = username
        self.email = email
        self.mfa_enabled = mfa_enabled


class MFAClient:
    """Client for interacting with the MFA system"""

    def __init__(self, base_url: str = MFA_API_URL):
        self.base_url = base_url

    def register_user(self, username: str, email: str, password: str) -> dict:
        """Register a new user"""
        response = requests.post(
            f"{self.base_url}/auth/register",
            json={"username": username, "email": email, "password": password},
        )
        response.raise_for_status()
        return response.json()

    def login_user(self, username: str, password: str) -> dict:
        """Login user"""
        response = requests.post(
            f"{self.base_url}/auth/login",
            json={"username": username, "password": password},
        )
        response.raise_for_status()
        return response.json()

    def verify_token(self, token: str) -> dict:
        """Verify JWT token"""
        response = requests.get(
            f"{self.base_url}/auth/validate",
            cookies={"mfa_session": token},
        )
        response.raise_for_status()
        return response.json()

    def setup_totp(self, token: str) -> dict:
        """Setup TOTP for user"""
        response = requests.post(
            f"{self.base_url}/mfa/totp/setup",
            headers={"Authorization": f"Bearer {token}"},
        )
        response.raise_for_status()
        return response.json()

    def verify_totp(self, token: str, totp_code: str) -> dict:
        """Verify TOTP code"""
        response = requests.post(
            f"{self.base_url}/mfa/totp/verify",
            headers={"Authorization": f"Bearer {token}"},
            json={"token": totp_code},
        )
        response.raise_for_status()
        return response.json()

    def verify_mfa_challenge(self, method: str, code: str, cookies: dict) -> dict:
        """Verify MFA challenge during login"""
        response = requests.post(
            f"{self.base_url}/mfa/verify",
            json={"method": method, "code": code},
            cookies=cookies,
        )
        response.raise_for_status()
        return response.json()


# Initialize MFA client
mfa_client = MFAClient()


@login_manager.user_loader
def load_user(user_id):
    """Load user for Flask-Login"""
    # In production, load from database
    # For this example, we'll return a basic user
    if 'user_data' in session:
        data = session['user_data']
        return User(
            user_id=data['user_id'],
            username=data['username'],
            email=data.get('email', ''),
            mfa_enabled=data.get('mfa_enabled', False)
        )
    return None


def mfa_required(f):
    """Decorator to require MFA verification"""

    @wraps(f)
    @login_required
    def decorated_function(*args, **kwargs):
        if current_user.mfa_enabled and not session.get('mfa_verified'):
            return jsonify({"error": "MFA verification required"}), 403
        return f(*args, **kwargs)

    return decorated_function


# Routes
@app.route('/register', methods=['POST'])
def register():
    """User registration"""
    data = request.json
    try:
        result = mfa_client.register_user(
            data['username'], data['email'], data['password']
        )
        return jsonify({"message": "Registration successful", "user": result}), 201
    except requests.HTTPError as e:
        return jsonify({"error": str(e)}), 400


@app.route('/login', methods=['POST'])
def login():
    """User login"""
    data = request.json
    try:
        result = mfa_client.login_user(data['username'], data['password'])

        # Store user data in session
        session['user_data'] = {
            'user_id': result['user_id'],
            'username': result['username'],
            'email': result['email'],
            'mfa_enabled': result['mfa_enabled'],
        }

        # Store access token
        session['access_token'] = result['access_token']

        if result.get('requires_mfa'):
            # User needs to complete MFA
            session['mfa_verified'] = False
            return jsonify({
                "message": "MFA verification required",
                "requires_mfa": True,
            }), 200

        # Create Flask-Login user
        user = User(
            result['user_id'],
            result['username'],
            result['email'],
            result['mfa_enabled']
        )
        login_user(user)
        session['mfa_verified'] = True

        return jsonify({
            "message": "Login successful",
            "user": {
                "id": result['user_id'],
                "username": result['username'],
            }
        }), 200

    except requests.HTTPError as e:
        return jsonify({"error": str(e)}), 400


@app.route('/verify-mfa', methods=['POST'])
def verify_mfa():
    """Verify MFA challenge"""
    data = request.json
    try:
        # Get cookies for MFA session
        cookies = {'mfa_session': session.get('access_token')}

        result = mfa_client.verify_mfa_challenge(
            method=data['method'],
            code=data['code'],
            cookies=cookies
        )

        # Update session
        session['access_token'] = result['access_token']
        session['mfa_verified'] = True

        # Login user
        user_data = session['user_data']
        user = User(
            user_data['user_id'],
            user_data['username'],
            user_data['email'],
            user_data['mfa_enabled']
        )
        login_user(user)

        return jsonify({"message": "MFA verification successful"}), 200

    except requests.HTTPError as e:
        return jsonify({"error": str(e)}), 400


@app.route('/logout', methods=['POST'])
@login_required
def logout_route():
    """User logout"""
    logout_user()
    session.clear()
    return jsonify({"message": "Logged out successfully"}), 200


@app.route('/setup-mfa', methods=['POST'])
@login_required
def setup_mfa():
    """Setup MFA for user"""
    try:
        token = session.get('access_token')
        result = mfa_client.setup_totp(token)

        return jsonify({
            "message": "Scan QR code with authenticator app",
            "qr_code": result['qr_code'],
            "secret": result['secret'],
            "backup_codes": result['backup_codes'],
        }), 200

    except requests.HTTPError as e:
        return jsonify({"error": str(e)}), 400


@app.route('/protected', methods=['GET'])
@mfa_required
def protected():
    """Example protected route"""
    return jsonify({
        "message": "Access granted to protected resource",
        "user": {
            "id": current_user.id,
            "username": current_user.username,
        }
    }), 200


if __name__ == '__main__':
    app.run(debug=True, port=5000)
