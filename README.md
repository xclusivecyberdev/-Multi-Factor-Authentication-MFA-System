# Multi-Factor Authentication (MFA) System

A comprehensive, production-ready multi-factor authentication system built with Python, FastAPI, and modern security best practices.

## Features

### Authentication Methods

- **TOTP (Time-based One-Time Password)**: Authenticator app integration with QR code generation using `pyotp`
- **SMS Verification**: SMS-based codes via Twilio integration
- **Backup Codes**: Secure recovery codes for account access
- **Biometric Authentication**: WebAuthn/FIDO2 simulation for fingerprint/face recognition

### Security Features

- Password hashing with bcrypt
- JWT-based session management with secure HTTP-only cookies
- Rate limiting on authentication endpoints
- Account lockout after failed login attempts
- CSRF protection with SameSite cookies
- Security headers (HSTS, X-Frame-Options, etc.)
- Comprehensive audit logging
- Token expiration and rotation
- Progressive account lockout

### Account Recovery

- Email-based password reset
- MFA reset mechanisms
- Recovery token management
- Secure token expiration

## Architecture

```
mfa-system/
├── app/
│   ├── models/          # Database models
│   ├── services/        # Business logic
│   ├── routes/          # API endpoints
│   ├── middleware/      # Security middleware
│   ├── templates/       # HTML templates
│   └── static/          # CSS/JS files
├── config/              # Configuration management
├── examples/            # Integration examples
├── tests/               # Test suite
├── main.py             # FastAPI application
└── requirements.txt    # Dependencies
```

## Quick Start

### Prerequisites

- Python 3.8+
- pip
- Virtual environment (recommended)

### Installation

1. **Clone the repository**
   ```bash
   git clone <repository-url>
   cd -Multi-Factor-Authentication-MFA-System
   ```

2. **Create and activate virtual environment**
   ```bash
   python -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

4. **Configure environment variables**
   ```bash
   cp .env.example .env
   # Edit .env with your configuration
   ```

5. **Run the application**
   ```bash
   python main.py
   ```

   The application will be available at http://localhost:8000

### Docker Deployment (Optional)

```bash
docker build -t mfa-system .
docker run -p 8000:8000 mfa-system
```

## Usage

### API Documentation

Once running, visit:
- Swagger UI: http://localhost:8000/docs
- ReDoc: http://localhost:8000/redoc

### Basic Workflow

#### 1. Register a User

```bash
curl -X POST http://localhost:8000/auth/register \
  -H "Content-Type: application/json" \
  -d '{
    "username": "user123",
    "email": "user@example.com",
    "password": "SecurePass123!"
  }'
```

#### 2. Login

```bash
curl -X POST http://localhost:8000/auth/login \
  -H "Content-Type: application/json" \
  -d '{
    "username": "user123",
    "password": "SecurePass123!"
  }'
```

Response:
```json
{
  "access_token": "eyJ0eXAi...",
  "token_type": "bearer",
  "user_id": "...",
  "username": "user123",
  "mfa_enabled": false,
  "requires_mfa": false
}
```

#### 3. Setup TOTP MFA

```bash
curl -X POST http://localhost:8000/mfa/totp/setup \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN"
```

Response includes:
- QR code (base64 image)
- Secret key
- Provisioning URI
- Backup codes

#### 4. Verify TOTP

Scan the QR code with an authenticator app (Google Authenticator, Authy, etc.), then:

```bash
curl -X POST http://localhost:8000/mfa/totp/verify \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "token": "123456"
  }'
```

#### 5. Login with MFA

After enabling MFA, login requires two steps:

```bash
# Step 1: Initial login
curl -X POST http://localhost:8000/auth/login \
  -H "Content-Type: application/json" \
  -d '{
    "username": "user123",
    "password": "SecurePass123!"
  }'

# Response: requires_mfa: true, provides temp token

# Step 2: Verify MFA
curl -X POST http://localhost:8000/mfa/verify \
  -H "Content-Type: application/json" \
  -d '{
    "method": "totp",
    "code": "123456"
  }' \
  --cookie "mfa_session=TEMP_TOKEN"
```

## Configuration

### Environment Variables

Create a `.env` file with the following variables:

```env
# Application
APP_NAME=MFA Authentication System
DEBUG=false

# Security
SECRET_KEY=your-secret-key-here-change-in-production
ACCESS_TOKEN_EXPIRE_MINUTES=30

# Database
DATABASE_URL=sqlite+aiosqlite:///./mfa_system.db

# TOTP Settings
TOTP_ISSUER=MFA System
TOTP_PERIOD=30
TOTP_DIGITS=6

# SMS Settings (Twilio)
TWILIO_ACCOUNT_SID=your-twilio-sid
TWILIO_AUTH_TOKEN=your-twilio-token
TWILIO_PHONE_NUMBER=+1234567890

# Email Settings
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USERNAME=your-email@gmail.com
SMTP_PASSWORD=your-app-password
SMTP_FROM_EMAIL=noreply@mfasystem.com

# Rate Limiting
RATE_LIMIT_ENABLED=true
RATE_LIMIT_PER_MINUTE=5
RATE_LIMIT_PER_HOUR=50
```

## Integration Examples

### FastAPI Integration

```python
from examples.fastapi_integration import MFAClient

mfa_client = MFAClient("http://localhost:8000")

# Register user
await mfa_client.register_user("username", "email@example.com", "password")

# Login
result = await mfa_client.login_user("username", "password")
```

See `examples/fastapi_integration.py` for complete example.

### Flask Integration

```python
from examples.flask_integration import MFAClient

mfa_client = MFAClient("http://localhost:8000")

# Register user
mfa_client.register_user("username", "email@example.com", "password")
```

See `examples/flask_integration.py` for complete example.

### Python Client

```python
from examples.python_client import MFASystemClient

client = MFASystemClient("http://localhost:8000")

# Register
client.register("username", "email@example.com", "password")

# Login
token = client.login("username", "password")

# Setup TOTP
totp_data = client.setup_totp(token)
```

See `examples/python_client.py` for complete example.

## Testing

Run the test suite:

```bash
# Run all tests
pytest

# Run with coverage
pytest --cov=app --cov-report=html

# Run specific test file
pytest tests/test_auth_service.py
```

## Security Best Practices

### Implemented

✅ Password hashing with bcrypt (cost factor 12)
✅ JWT tokens with expiration
✅ HTTP-only secure cookies
✅ CSRF protection with SameSite cookies
✅ Rate limiting on authentication endpoints
✅ Account lockout after failed attempts
✅ Progressive lockout duration
✅ Audit logging for security events
✅ Security headers (HSTS, X-Frame-Options, etc.)
✅ Input validation and sanitization
✅ SQL injection prevention (parameterized queries)
✅ XSS protection

### Recommended for Production

- Use HTTPS in production
- Configure proper CORS settings
- Use PostgreSQL or MySQL instead of SQLite
- Set up Redis for session storage
- Configure real email service (SendGrid, AWS SES, etc.)
- Set up monitoring and alerting
- Regular security audits
- Keep dependencies updated
- Use environment-specific configurations
- Implement backup and recovery procedures

## API Endpoints

### Authentication

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/auth/register` | Register new user |
| POST | `/auth/login` | User login |
| POST | `/auth/logout` | User logout |
| GET | `/auth/validate` | Validate session token |

### MFA

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/mfa/totp/setup` | Setup TOTP |
| POST | `/mfa/totp/verify` | Verify TOTP token |
| POST | `/mfa/sms/setup` | Setup SMS MFA |
| POST | `/mfa/sms/verify` | Verify SMS code |
| POST | `/mfa/biometric/setup` | Setup biometric |
| POST | `/mfa/verify` | Verify MFA challenge |
| GET | `/mfa/methods` | Get user's MFA methods |
| DELETE | `/mfa/methods/{id}` | Disable MFA method |

### Recovery

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/recovery/password-reset/request` | Request password reset |
| POST | `/recovery/password-reset/confirm` | Confirm password reset |
| POST | `/recovery/mfa-reset/request` | Request MFA reset |
| POST | `/recovery/mfa-reset/confirm` | Confirm MFA reset |

### User

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/user/profile` | Get user profile |
| GET | `/user/audit-logs` | Get audit logs |
| DELETE | `/user/account` | Delete account |

## Troubleshooting

### Common Issues

**Database errors**
```bash
# Reset database
rm mfa_system.db
python main.py  # Will recreate tables
```

**SMS not sending**
- Check Twilio credentials in `.env`
- Verify phone number format (E.164)
- Check Twilio account balance

**TOTP verification failing**
- Ensure device time is synchronized
- Check TOTP window setting
- Verify secret was stored correctly

## Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests
5. Submit a pull request

## License

MIT License - see LICENSE file for details

## Support

For issues, questions, or contributions:
- Open an issue on GitHub
- Check the documentation
- Review the examples

## Acknowledgments

Built with:
- FastAPI - Modern web framework
- SQLAlchemy - SQL toolkit and ORM
- pyotp - TOTP/HOTP library
- Twilio - SMS service
- bcrypt - Password hashing
- python-jose - JWT tokens
- QRCode - QR code generation

## Roadmap

Future enhancements:
- [ ] WebAuthn/FIDO2 real implementation
- [ ] Email-based MFA
- [ ] Push notification MFA
- [ ] Hardware token support (YubiKey)
- [ ] Admin dashboard
- [ ] User analytics
- [ ] Multi-tenancy support
- [ ] Mobile app integration
- [ ] GraphQL API
- [ ] Microservices architecture

---

**Built with security and user experience in mind.**
