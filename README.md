# SafeVault - Secure Web Application

A secure web application implementing best practices for mitigating SQL injection and XSS vulnerabilities.

## 🔒 Security Features

### 1. **SQL Injection Prevention**
- **Parameterized Queries**: Uses Entity Framework Core with parameterized queries
- **Input Validation**: Regex patterns to detect malicious SQL keywords
- **Database Context**: Secure ORM layer prevents direct SQL execution
- **Attack Detection**: Monitors for common SQL injection patterns

### 2. **Cross-Site Scripting (XSS) Prevention**
- **HTML Encoding**: All user inputs are encoded before storage
- **Content Security Policy**: Strict CSP headers prevent inline script execution
- **Input Sanitization**: Detects and blocks script tags and event handlers
- **Output Encoding**: Data is properly encoded when displayed

### 3. **Additional Security Measures**
- **Security Headers**: X-Frame-Options, X-XSS-Protection, X-Content-Type-Options
- **HTTPS Enforcement**: Redirects to secure connections in production
- **CORS Policy**: Controlled cross-origin resource sharing
- **Input Length Limits**: Maximum field lengths to prevent buffer attacks
- **Duplicate Prevention**: Checks for existing usernames and emails

## 📁 Project Structure

```
SafeVault/
├── Controllers/
│   └── UsersController.cs          # Secure API endpoints
├── Models/
│   └── User.cs                     # User entity with validation
├── Data/
│   └── ApplicationDbContext.cs     # Database context
├── DTOs/
│   └── UserSubmitDto.cs            # Data transfer object
├── Tests/
│   └── TestInputValidation.cs      # Security tests
├── Database/
│   └── database.sql                # Database schema
├── wwwroot/
│   └── webform.html                # Secure web form
├── Program.cs                      # Application configuration
└── SafeVault.csproj                # Project dependencies
```

## 🚀 Getting Started

### Prerequisites
- .NET 8.0 SDK
- Visual Studio 2022 or VS Code

### Installation

1. **Restore NuGet packages**:
```bash
dotnet restore
```

2. **Build the project**:
```bash
dotnet build
```

3. **Run the application**:
```bash
dotnet run
```

4. **Access the application**:
   - Navigate to `http://localhost:5000` or `https://localhost:5001`
   - The web form will be displayed automatically

## 🧪 Running Security Tests

### Run all tests:
```bash
dotnet test
```

### Run specific test categories:
```bash
# SQL Injection tests only
dotnet test --filter "FullyQualifiedName~TestForSQLInjection"

# XSS tests only
dotnet test --filter "FullyQualifiedName~TestForXSS"
```

## 📋 Test Coverage

The test suite includes:

### SQL Injection Tests
- ✅ Classic OR-based injection (`admin' OR '1'='1`)
- ✅ UNION SELECT attacks
- ✅ DROP TABLE attempts
- ✅ Comment-based injection (`--`, `/**/`)
- ✅ Stacked queries

### XSS Tests
- ✅ Script tag injection (`<script>alert(1)</script>`)
- ✅ Event handler injection (`onerror=`, `onload=`)
- ✅ Iframe injection
- ✅ JavaScript protocol (`javascript:`)
- ✅ HTML entity encoding

### Input Validation Tests
- ✅ Empty fields
- ✅ Length constraints
- ✅ Email format validation
- ✅ Duplicate prevention
- ✅ Character restrictions

### Advanced Attack Scenarios
- ✅ Combined SQL + XSS attacks
- ✅ URL encoded payloads
- ✅ Null byte injection

## 🔧 Configuration

### Database Connection
Edit `appsettings.json` to configure the database:

```json
{
  "ConnectionStrings": {
    "DefaultConnection": "Data Source=safevault.db"
  }
}
```

### Security Headers
Configured in `Program.cs`:
- X-Frame-Options: DENY
- X-XSS-Protection: 1; mode=block
- X-Content-Type-Options: nosniff
- Content-Security-Policy
- Referrer-Policy

## 📖 API Endpoints

### POST `/api/users/submit`
Submit a new user with validation

**Request Body**:
```json
{
  "username": "validuser123",
  "email": "user@example.com"
}
```

**Response** (Success):
```json
{
  "message": "User registered successfully",
  "userId": 1,
  "username": "validuser123"
}
```

### GET `/api/users`
Retrieve all users

### GET `/api/users/{id}`
Retrieve a specific user by ID

## 🛡️ Security Best Practices Implemented

1. **Defense in Depth**: Multiple layers of security validation
2. **Least Privilege**: Database operations through ORM only
3. **Input Validation**: Client-side and server-side validation
4. **Output Encoding**: HTML encoding for all user-generated content
5. **Secure Configuration**: HTTPS, secure headers, CORS policies
6. **Error Handling**: Generic error messages to prevent information leakage
7. **Logging**: Security events are logged for audit trails

## 📚 Key Security Concepts

### Parameterized Queries
```csharp
// ✅ SECURE: Entity Framework uses parameterized queries
var user = await _context.Users
    .Where(u => u.Username == username)
    .FirstOrDefaultAsync();

// ❌ VULNERABLE: Never concatenate user input
// var query = $"SELECT * FROM Users WHERE Username = '{username}'";
```

### HTML Encoding
```csharp
// ✅ SECURE: Encode user input
var user = new User
{
    Username = _htmlEncoder.Encode(userDto.Username),
    Email = _htmlEncoder.Encode(userDto.Email)
};
```

### Content Security Policy
```html
<meta http-equiv="Content-Security-Policy" 
      content="default-src 'self'; script-src 'self';">
```

## 🎯 Learning Objectives Achieved

✅ Understand SQL injection vulnerabilities and prevention  
✅ Implement XSS protection mechanisms  
✅ Use parameterized queries with Entity Framework  
✅ Apply input validation and sanitization  
✅ Configure security headers  
✅ Write comprehensive security tests  
✅ Follow secure coding best practices  

## 🔄 Next Steps

This secure foundation will be extended in subsequent activities:
1. **Activity 2**: Authentication system implementation
2. **Activity 3**: Authorization and role-based access control

## 📄 License

This is an educational project for learning secure coding practices.

## 🤝 Contributing

This is a learning project. Focus on understanding the security concepts implemented.

---

**⚠️ Important Security Note**: While this application implements many security best practices, always conduct thorough security audits and penetration testing before deploying to production.
