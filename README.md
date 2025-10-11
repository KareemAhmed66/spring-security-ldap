how # Spring Security LDAP Authentication with JWT

This project implements LDAP authentication with JWT tokens for a REST API using Spring Boot.

## Features

- LDAP authentication integration
- JWT token generation and validation
- Stateless REST API authentication
- Protected and public endpoints
- Role-based access control from LDAP groups

## API Endpoints

### Authentication
- `POST /api/auth/login` - Authenticate with LDAP credentials and receive JWT token
- `GET /api/auth/validate` - Validate JWT token

### Protected Endpoints
- `GET /api/` - Welcome message (requires authentication)
- `GET /api/user` - Get current user information (requires authentication)
- `GET /api/admin` - Admin access (requires authentication)

### Public Endpoints
- `GET /api/public` - Public access (no authentication required)

## Configuration

The application is configured in `application.properties`:

```properties
# LDAP Configuration
spring.ldap.urls=ldap://localhost:10389
spring.ldap.base=ou=users,ou=system
spring.ldap.username=uid=admin,ou=system
spring.ldap.password=secret

# JWT Configuration
jwt.secret=mySecretKey123456789012345678901234567890
jwt.expiration=86400000

# Server Configuration
server.port=8080
```

## Usage

### 1. Login Request
```bash
POST /api/auth/login
Content-Type: application/json

{
  "username": "your-ldap-username",
  "password": "your-ldap-password"
}
```

### 2. Response
```json
{
  "token": "eyJhbGciOiJIUzUxMiJ9...",
  "type": "Bearer",
  "username": "your-username",
  "roles": ["ROLE_USER"]
}
```

### 3. Using the Token
Include the JWT token in the Authorization header for protected endpoints:
```bash
GET /api/user
Authorization: Bearer eyJhbGciOiJIUzUxMiJ9...
```

## LDAP Configuration

The application expects an LDAP server running on `localhost:10389` with:
- Base DN: `ou=users,ou=system`
- User search pattern: `cn={0}`
- Groups location: `ou=groups`

## Dependencies

- Spring Boot 2.7.18
- Spring Security 5.7.11
- Spring LDAP 2.4.1
- JJWT 0.9.1
- UnboundID LDAP SDK 6.0.10

## Running the Application

```bash
./mvnw.cmd spring-boot:run
```

The application will start on port 8080.
