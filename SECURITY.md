# Security Implementation Guide

## Overview
This document details the security measures implemented in SafeVault to protect against common web vulnerabilities.

## 1. SQL Injection Prevention

### What is SQL Injection?
SQL injection is a code injection technique where attackers insert malicious SQL code into application queries, potentially accessing, modifying, or deleting data.

### Example Attack:
```sql
-- User input: admin' OR '1'='1'--
SELECT * FROM Users WHERE Username = 'admin' OR '1'='1'--' AND Password = 'xxx'
-- This bypasses authentication by making the WHERE clause always true
```

### Protection Mechanisms:

#### A. Parameterized Queries (Primary Defense)
Entity Framework Core automatically uses parameterized queries:

```csharp
// ✅ SECURE: EF Core uses parameters
var user = await _context.Users
    .Where(u => u.Username == username)
    .FirstOrDefaultAsync();

// Generated SQL: SELECT * FROM Users WHERE Username = @p0
// Parameter @p0 is safely escaped and typed
```

#### B. Input Validation
```csharp
private bool IsValidInput(string input)
{
    var sqlPatterns = new[]
    {
        "--", "/*", "*/", ";--", ";",
        "alter", "drop", "exec", "execute",
        "insert", "select", "update", "delete"
    };
    
    var lowerInput = input.ToLower();
    foreach (var pattern in sqlPatterns)
    {
        if (lowerInput.Contains(pattern))
        {
            return false; // Malicious pattern detected
        }
    }
    return true;
}
```

#### C. ORM Layer
Using Entity Framework Core provides an abstraction layer that:
- Prevents direct SQL execution
- Automatically parameterizes all queries
- Type-checks all parameters

## 2. Cross-Site Scripting (XSS) Prevention

### What is XSS?
XSS attacks inject malicious scripts into web pages viewed by other users, potentially stealing credentials or performing unauthorized actions.

### Example Attack:
```html
<!-- User input: <script>alert(document.cookie)</script> -->
<div>Welcome, <script>alert(document.cookie)</script></div>
<!-- This would execute JavaScript in the victim's browser -->
```

### Protection Mechanisms:

#### A. HTML Encoding (Primary Defense)
```csharp
// Encode all user input before storage
var user = new User
{
    Username = _htmlEncoder.Encode(userDto.Username),
    Email = _htmlEncoder.Encode(userDto.Email)
};

// Input: <script>alert(1)</script>
// Encoded: &lt;script&gt;alert(1)&lt;/script&gt;
// Displayed as text, not executed
```

#### B. Content Security Policy
```html
<meta http-equiv="Content-Security-Policy" 
      content="default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline';">
```

Benefits:
- Blocks inline JavaScript execution
- Restricts script sources to same origin
- Prevents eval() and similar functions

#### C. Security Headers
```csharp
app.Use(async (context, next) =>
{
    context.Response.Headers.Add("X-XSS-Protection", "1; mode=block");
    context.Response.Headers.Add("X-Content-Type-Options", "nosniff");
    context.Response.Headers.Add("X-Frame-Options", "DENY");
    await next();
});
```

#### D. Input Pattern Detection
```csharp
private bool IsValidInput(string input)
{
    var xssPatterns = new[]
    {
        "<script", "</script>", "javascript:",
        "onerror=", "onload=", "onclick=",
        "<iframe", "eval(", "expression("
    };
    
    foreach (var pattern in xssPatterns)
    {
        if (input.ToLower().Contains(pattern))
        {
            return false;
        }
    }
    return true;
}
```

## 3. Input Validation

### Multi-Layer Validation Approach

#### Layer 1: Client-Side (UX Enhancement)
```html
<input 
    type="text" 
    id="username" 
    pattern="[a-zA-Z0-9_]+"
    minlength="3" 
    maxlength="100"
    required>
```

#### Layer 2: Server-Side Validation Attributes
```csharp
[Required(ErrorMessage = "Username is required")]
[StringLength(100, MinimumLength = 3)]
[RegularExpression(@"^[a-zA-Z0-9_]+$")]
public string Username { get; set; }
```

#### Layer 3: Custom Security Validation
```csharp
public async Task<IActionResult> Submit([FromBody] UserSubmitDto userDto)
{
    // Automatic model validation
    if (!ModelState.IsValid)
        return BadRequest(ModelState);
    
    // Custom security checks
    if (!IsValidInput(userDto.Username))
        return BadRequest("Invalid input detected");
    
    // Business logic
    // ...
}
```

## 4. Security Headers

### Implemented Headers:

| Header | Value | Purpose |
|--------|-------|---------|
| X-Frame-Options | DENY | Prevents clickjacking attacks |
| X-XSS-Protection | 1; mode=block | Browser XSS filter enabled |
| X-Content-Type-Options | nosniff | Prevents MIME type sniffing |
| Content-Security-Policy | default-src 'self' | Restricts resource loading |
| Referrer-Policy | strict-origin-when-cross-origin | Controls referrer information |

## 5. Database Security

### Entity Framework Configuration
```csharp
protected override void OnModelCreating(ModelBuilder modelBuilder)
{
    modelBuilder.Entity<User>(entity =>
    {
        // Unique constraints prevent duplicates
        entity.HasIndex(e => e.Username).IsUnique();
        entity.HasIndex(e => e.Email).IsUnique();
        
        // Length constraints prevent buffer attacks
        entity.Property(e => e.Username).HasMaxLength(100);
        entity.Property(e => e.Email).HasMaxLength(100);
    });
}
```

## 6. Error Handling

### Secure Error Messages
```csharp
catch (DbUpdateException ex)
{
    _logger.LogError(ex, "Database error");
    // ✅ Generic message to user
    return StatusCode(500, new { message = "An error occurred" });
    // ❌ Don't expose: return StatusCode(500, ex.Message);
}
```

Benefits:
- Prevents information leakage
- Logs detailed errors for developers
- Shows generic messages to users

## 7. Testing Strategy

### Test Categories:

#### SQL Injection Tests
```csharp
[Test]
public async Task TestForSQLInjection_DropTableAttempt()
{
    var maliciousDto = new UserSubmitDto
    {
        Username = "admin'; DROP TABLE Users;--",
        Email = "test@example.com"
    };
    
    var result = await _controller.Submit(maliciousDto);
    
    Assert.That(result, Is.InstanceOf<BadRequestObjectResult>());
}
```

#### XSS Tests
```csharp
[Test]
public async Task TestForXSS_ScriptTagInUsername()
{
    var maliciousDto = new UserSubmitDto
    {
        Username = "<script>alert('XSS')</script>",
        Email = "test@example.com"
    };
    
    var result = await _controller.Submit(maliciousDto);
    
    Assert.That(result, Is.InstanceOf<BadRequestObjectResult>());
}
```

## 8. Defense in Depth

SafeVault implements multiple security layers:

1. **Client-Side**: HTML5 validation, CSP meta tags
2. **Transport**: HTTPS enforcement
3. **Application**: Input validation, encoding, security headers
4. **Data Access**: Parameterized queries, ORM
5. **Database**: Constraints, indexes, type enforcement

## 9. Security Checklist

- [x] Parameterized queries for all database operations
- [x] HTML encoding for all user-generated content
- [x] Input validation (client and server-side)
- [x] Security headers configured
- [x] HTTPS enforcement
- [x] CORS policy defined
- [x] Error messages sanitized
- [x] Logging implemented
- [x] Comprehensive tests written
- [x] SQL injection tests passing
- [x] XSS tests passing

## 10. Common Vulnerabilities Mitigated

| Vulnerability | OWASP Top 10 | Mitigation |
|--------------|--------------|------------|
| SQL Injection | A03:2021 | Parameterized queries, input validation |
| XSS | A03:2021 | HTML encoding, CSP, input validation |
| Broken Access Control | A01:2021 | Validation, authentication (future) |
| Security Misconfiguration | A05:2021 | Security headers, HTTPS |
| Injection | A03:2021 | Input validation, encoding |

## Resources

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [OWASP SQL Injection](https://owasp.org/www-community/attacks/SQL_Injection)
- [OWASP XSS](https://owasp.org/www-community/attacks/xss/)
- [Microsoft Security Best Practices](https://docs.microsoft.com/en-us/aspnet/core/security/)

---

**Note**: Security is an ongoing process. Regularly update dependencies, conduct security audits, and stay informed about new vulnerabilities.
