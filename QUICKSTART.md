# SafeVault - Quick Start Guide

## 🚀 Get Started in 3 Steps

### Step 1: Build the Project
```bash
cd /home/hassan/Documents/Projects/SafeVault
dotnet build
```

### Step 2: Run the Tests
```bash
dotnet test
```
Expected: 17+ tests passing (SQL Injection, XSS, and validation tests)

### Step 3: Run the Application
```bash
dotnet run
```
Then open your browser to: `http://localhost:5000`

## 📋 What You'll See

1. **Web Form** (`/webform.html`) - User registration form with:
   - Client-side validation
   - Content Security Policy
   - Secure form submission

2. **API Endpoints**:
   - `POST /api/users/submit` - Register a new user
   - `GET /api/users` - Get all users
   - `GET /api/users/{id}` - Get user by ID

3. **Swagger UI** (Development only):
   - Navigate to `/swagger` to explore the API

## 🧪 Test the Security Features

### Test SQL Injection Protection
Try submitting these in the web form (they should be blocked):
```
Username: admin' OR '1'='1'--
Username: admin'; DROP TABLE Users;--
```

### Test XSS Protection
Try submitting these (they should be blocked):
```
Username: <script>alert('XSS')</script>
Username: user<iframe>
```

### Test Valid Input
This should work:
```
Username: john_doe123
Email: john@example.com
```

## 📊 Database

The application uses SQLite with an in-memory/file database (`safevault.db`).
- Database is created automatically on first run
- Schema is defined in `Database/database.sql` for reference

## 🔍 View Logs

The application logs security events:
- SQL injection attempts
- XSS detection
- Validation failures
- Successful user registrations

Logs appear in the console when running the application.

## 📖 Documentation

- **README.md** - Full project documentation
- **SECURITY.md** - Detailed security implementation guide
- **ACTIVITY1_SUMMARY.md** - Activity completion summary

## ⚡ Quick Commands Reference

```bash
# Clean build
dotnet clean && dotnet build

# Run tests with detailed output
dotnet test --verbosity normal

# Run specific tests
dotnet test --filter "FullyQualifiedName~TestForSQLInjection"
dotnet test --filter "FullyQualifiedName~TestForXSS"

# Run application
dotnet run

# Watch mode (auto-rebuild on changes)
dotnet watch run
```

## 🎯 Key Files to Review

1. **Controllers/UsersController.cs** - See secure coding in action
2. **Tests/TestInputValidation.cs** - See security test examples
3. **wwwroot/webform.html** - See client-side security
4. **Program.cs** - See security headers configuration

## 💡 Tips

- Check the browser console for CSP violations
- Monitor the application logs for security events
- Try modifying test cases to understand attack patterns
- Review the SECURITY.md for detailed explanations

## ✅ Success Indicators

You'll know everything is working when:
- ✅ Build completes without errors
- ✅ 17+ tests pass
- ✅ Application starts on port 5000
- ✅ Web form loads and validates input
- ✅ Malicious inputs are rejected
- ✅ Valid inputs create users successfully

---

**Ready to explore secure web development with SafeVault! 🔒**
