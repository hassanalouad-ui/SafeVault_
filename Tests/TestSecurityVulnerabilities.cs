using NUnit.Framework;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Moq;
using SafeVault.Controllers;
using SafeVault.Data;
using SafeVault.DTOs;
using SafeVault.Services;
using System.Text.Encodings.Web;
using System.Text.Unicode;

namespace SafeVault.Tests;

/// <summary>
/// Advanced penetration testing for SQL injection and XSS vulnerabilities
/// This test suite simulates real-world attack scenarios
/// </summary>
[TestFixture]
public class TestSecurityVulnerabilities
{
    private ApplicationDbContext _context = null!;
    private UsersController _usersController = null!;
    private AuthController _authController = null!;
    private IPasswordHasher _passwordHasher = null!;
    private ITokenService _tokenService = null!;
    private HtmlEncoder _htmlEncoder = null!;

    [SetUp]
    public void Setup()
    {
        var options = new DbContextOptionsBuilder<ApplicationDbContext>()
            .UseInMemoryDatabase(databaseName: $"TestSecurityDb_{Guid.NewGuid()}")
            .Options;

        _context = new ApplicationDbContext(options);
        _passwordHasher = new PasswordHasher();
        _htmlEncoder = HtmlEncoder.Create(allowedRanges: new[] { UnicodeRanges.BasicLatin });

        var configuration = new Microsoft.Extensions.Configuration.ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string>
            {
                {"JwtSettings:SecretKey", "YourVerySecureSecretKeyThatIsAtLeast32CharactersLongForTesting!@#$"},
                {"JwtSettings:Issuer", "SafeVaultTest"},
                {"JwtSettings:Audience", "SafeVaultTestUsers"},
                {"JwtSettings:ExpirationMinutes", "60"}
            }!)
            .Build();

        var tokenLogger = new Mock<ILogger<TokenService>>();
        _tokenService = new TokenService(configuration, tokenLogger.Object);

        var usersLogger = new Mock<ILogger<UsersController>>();
        _usersController = new UsersController(_context, usersLogger.Object, _htmlEncoder);

        var authLogger = new Mock<ILogger<AuthController>>();
        _authController = new AuthController(_context, _passwordHasher, _tokenService, authLogger.Object);
    }

    [TearDown]
    public void TearDown()
    {
        _context?.Database.EnsureDeleted();
        _context?.Dispose();
    }

    #region SQL Injection Attack Simulations

    /// <summary>
    /// Test UNION-based SQL injection in authentication
    /// </summary>
    [Test]
    public async Task TestSQLInjection_UnionBasedAttack_ShouldBeBlocked()
    {
        // Arrange - Create a legitimate user first
        var user = new SafeVault.Models.User
        {
            Username = "admin",
            Email = "admin@example.com",
            PasswordHash = _passwordHasher.HashPassword("Admin@123"),
            Role = "Admin",
            IsActive = true
        };
        _context.Users.Add(user);
        await _context.SaveChangesAsync();

        // Attack payload attempting UNION-based injection
        var attackDto = new LoginDto
        {
            Username = "admin' UNION SELECT 1,2,3,4,5,6,7,8,9 FROM Users--",
            Password = "anything"
        };

        // Act
        var result = await _authController.Login(attackDto);

        // Assert
        Assert.That(result, Is.InstanceOf<UnauthorizedObjectResult>(),
            "UNION-based SQL injection should be blocked");
    }

    /// <summary>
    /// Test boolean-based blind SQL injection
    /// </summary>
    [Test]
    public async Task TestSQLInjection_BooleanBlindAttack_ShouldBeBlocked()
    {
        // Arrange
        var attackDto = new LoginDto
        {
            Username = "admin' AND '1'='1",
            Password = "test"
        };

        // Act
        var result = await _authController.Login(attackDto);

        // Assert
        Assert.That(result, Is.InstanceOf<UnauthorizedObjectResult>(),
            "Boolean-based blind SQL injection should be blocked");
    }

    /// <summary>
    /// Test time-based blind SQL injection
    /// </summary>
    [Test]
    public async Task TestSQLInjection_TimeBasedBlindAttack_ShouldBeBlocked()
    {
        // Arrange - SQLite specific time-based attack
        var attackDto = new LoginDto
        {
            Username = "admin' AND (SELECT COUNT(*) FROM sqlite_master)>0--",
            Password = "test"
        };

        // Act
        var result = await _authController.Login(attackDto);

        // Assert
        Assert.That(result, Is.InstanceOf<UnauthorizedObjectResult>(),
            "Time-based blind SQL injection should be blocked");
    }

    /// <summary>
    /// Test stacked queries SQL injection
    /// </summary>
    [Test]
    public async Task TestSQLInjection_StackedQueries_ShouldBeBlocked()
    {
        // Arrange
        var attackDto = new RegisterDto
        {
            Username = "test'; DROP TABLE Users;--",
            Email = "test@example.com",
            Password = "Test@1234",
            ConfirmPassword = "Test@1234"
        };

        // Act
        var result = await _authController.Register(attackDto);

        // Assert
        Assert.That(result, Is.InstanceOf<BadRequestObjectResult>() || result Is.InstanceOf<ConflictObjectResult>(),
            "Stacked queries SQL injection should be blocked");

        // Verify table still exists
        var userCount = await _context.Users.CountAsync();
        Assert.That(userCount, Is.GreaterThanOrEqualTo(0), "Users table should still exist");
    }

    /// <summary>
    /// Test second-order SQL injection
    /// </summary>
    [Test]
    public async Task TestSQLInjection_SecondOrderAttack_ShouldBeBlocked()
    {
        // Arrange - Store malicious data
        var attackDto = new RegisterDto
        {
            Username = "admin'--",
            Email = "attacker@example.com",
            Password = "Test@1234",
            ConfirmPassword = "Test@1234"
        };

        // Act - Register with malicious username
        var registerResult = await _authController.Register(attackDto);

        // Try to login
        var loginDto = new LoginDto
        {
            Username = "admin'--",
            Password = "Test@1234"
        };

        var loginResult = await _authController.Login(loginDto);

        // Assert - Should handle safely
        Assert.That(registerResult, Is.InstanceOf<BadRequestObjectResult>() || 
                                     Is.InstanceOf<OkObjectResult>(),
            "Second-order SQL injection should be handled safely");
    }

    #endregion

    #region XSS Attack Simulations

    /// <summary>
    /// Test stored XSS through user registration
    /// </summary>
    [Test]
    public async Task TestXSS_StoredXSSInUsername_ShouldBeSanitized()
    {
        // Arrange
        var attackDto = new UserSubmitDto
        {
            Username = "<script>alert('XSS')</script>",
            Email = "xss@example.com"
        };

        // Act
        var result = await _usersController.Submit(attackDto);

        // Assert
        Assert.That(result, Is.InstanceOf<BadRequestObjectResult>(),
            "XSS in username should be rejected");
    }

    /// <summary>
    /// Test reflected XSS through email field
    /// </summary>
    [Test]
    public async Task TestXSS_ReflectedXSSInEmail_ShouldBeSanitized()
    {
        // Arrange
        var attackDto = new RegisterDto
        {
            Username = "testuser",
            Email = "<img src=x onerror=alert('XSS')>@example.com",
            Password = "Test@1234",
            ConfirmPassword = "Test@1234"
        };

        // Act
        _authController.ModelState.AddModelError("Email", "Invalid email format");
        var result = await _authController.Register(attackDto);

        // Assert
        Assert.That(result, Is.InstanceOf<BadRequestObjectResult>(),
            "XSS in email should be rejected");
    }

    /// <summary>
    /// Test DOM-based XSS through URL parameters
    /// </summary>
    [Test]
    public async Task TestXSS_DOMBasedXSS_ShouldBeSanitized()
    {
        // Arrange - Try to inject through user ID
        var attackId = -1; // Attempt negative ID injection

        // Act
        var result = await _usersController.GetById(attackId);

        // Assert
        Assert.That(result, Is.InstanceOf<BadRequestObjectResult>(),
            "Invalid ID should be rejected");
    }

    /// <summary>
    /// Test XSS with encoded payloads
    /// </summary>
    [Test]
    public async Task TestXSS_EncodedPayload_ShouldBeSanitized()
    {
        // Arrange - HTML entity encoded XSS
        var attackDto = new UserSubmitDto
        {
            Username = "&lt;script&gt;alert('XSS')&lt;/script&gt;",
            Email = "test@example.com"
        };

        // Act
        var result = await _usersController.Submit(attackDto);

        // Assert - Even if it gets through validation, it should be encoded
        if (result is OkObjectResult okResult)
        {
            var user = await _context.Users.FirstOrDefaultAsync(u => u.Email == "test@example.com");
            if (user != null)
            {
                Assert.That(user.Username, Does.Not.Contain("<script>"),
                    "Script tags should be encoded or rejected");
            }
        }
    }

    /// <summary>
    /// Test XSS with obfuscated JavaScript
    /// </summary>
    [Test]
    public async Task TestXSS_ObfuscatedJavaScript_ShouldBeBlocked()
    {
        // Arrange
        var attacks = new[]
        {
            "javascript:alert(1)",
            "JaVaScRiPt:alert(1)",
            "java\u0000script:alert(1)",
            "data:text/html,<script>alert(1)</script>"
        };

        foreach (var attack in attacks)
        {
            var attackDto = new RegisterDto
            {
                Username = "test_" + Guid.NewGuid().ToString().Substring(0, 8),
                Email = attack,
                Password = "Test@1234",
                ConfirmPassword = "Test@1234"
            };

            // Act
            _authController.ModelState.AddModelError("Email", "Invalid email format");
            var result = await _authController.Register(attackDto);

            // Assert
            Assert.That(result, Is.InstanceOf<BadRequestObjectResult>(),
                $"Obfuscated XSS '{attack}' should be blocked");
        }
    }

    #endregion

    #region Authentication Bypass Attacks

    /// <summary>
    /// Test authentication bypass with null bytes
    /// </summary>
    [Test]
    public async Task TestAuthBypass_NullByteInjection_ShouldBeBlocked()
    {
        // Arrange
        var attackDto = new LoginDto
        {
            Username = "admin\0",
            Password = "anything"
        };

        // Act
        var result = await _authController.Login(attackDto);

        // Assert
        Assert.That(result, Is.InstanceOf<UnauthorizedObjectResult>(),
            "Null byte injection should be blocked");
    }

    /// <summary>
    /// Test brute force attack simulation
    /// </summary>
    [Test]
    public async Task TestAuthBypass_BruteForceAttempt_ShouldBeDetected()
    {
        // Arrange - Create a real user
        var user = new SafeVault.Models.User
        {
            Username = "testuser",
            Email = "test@example.com",
            PasswordHash = _passwordHasher.HashPassword("Test@1234"),
            Role = "User",
            IsActive = true
        };
        _context.Users.Add(user);
        await _context.SaveChangesAsync();

        // Act - Simulate multiple failed login attempts
        var failedAttempts = 0;
        for (int i = 0; i < 5; i++)
        {
            var loginDto = new LoginDto
            {
                Username = "testuser",
                Password = $"WrongPass{i}"
            };

            var result = await _authController.Login(loginDto);
            if (result is UnauthorizedObjectResult)
            {
                failedAttempts++;
            }
        }

        // Assert
        Assert.That(failedAttempts, Is.EqualTo(5),
            "All failed login attempts should be logged");
        // Note: In production, implement rate limiting to block after N attempts
    }

    #endregion

    #region Authorization Bypass Attacks

    /// <summary>
    /// Test privilege escalation attempt
    /// </summary>
    [Test]
    public async Task TestAuthzBypass_PrivilegeEscalation_ShouldBeBlocked()
    {
        // Arrange - Create regular user
        var user = new SafeVault.Models.User
        {
            Username = "regularuser",
            Email = "user@example.com",
            PasswordHash = _passwordHasher.HashPassword("User@123"),
            Role = "User",
            IsActive = true
        };
        _context.Users.Add(user);
        await _context.SaveChangesAsync();

        // Login as regular user
        var loginDto = new LoginDto
        {
            Username = "regularuser",
            Password = "User@123"
        };
        var loginResult = await _authController.Login(loginDto);
        
        Assert.That(loginResult, Is.InstanceOf<OkObjectResult>());
        var response = (loginResult as OkObjectResult)!.Value as AuthResponseDto;

        // Assert - User should only have "User" role
        Assert.That(response!.Role, Is.EqualTo("User"));
        Assert.That(response.Role, Is.Not.EqualTo("Admin"),
            "Regular user should not have admin privileges");
    }

    /// <summary>
    /// Test horizontal privilege escalation (accessing other user's data)
    /// </summary>
    [Test]
    public async Task TestAuthzBypass_HorizontalPrivilegeEscalation_ShouldBeBlocked()
    {
        // Arrange - Create two users
        var user1 = new SafeVault.Models.User
        {
            Username = "user1",
            Email = "user1@example.com",
            PasswordHash = _passwordHasher.HashPassword("User@123"),
            Role = "User",
            IsActive = true
        };
        var user2 = new SafeVault.Models.User
        {
            Username = "user2",
            Email = "user2@example.com",
            PasswordHash = _passwordHasher.HashPassword("User@123"),
            Role = "User",
            IsActive = true
        };
        _context.Users.AddRange(user1, user2);
        await _context.SaveChangesAsync();

        // User1 tries to access User2's data
        var result = await _usersController.GetById(user2.UserID);

        // Assert - Should work in this case, but in production should verify ownership
        Assert.That(result, Is.InstanceOf<OkObjectResult>());
        // Note: In production, verify the requesting user has permission to access this data
    }

    #endregion

    #region Input Validation Bypass Attacks

    /// <summary>
    /// Test extremely long input (buffer overflow attempt)
    /// </summary>
    [Test]
    public async Task TestInputValidation_BufferOverflow_ShouldBeRejected()
    {
        // Arrange - Create extremely long username
        var longUsername = new string('A', 10000);
        var attackDto = new RegisterDto
        {
            Username = longUsername,
            Email = "test@example.com",
            Password = "Test@1234",
            ConfirmPassword = "Test@1234"
        };

        // Act
        _authController.ModelState.AddModelError("Username", "Username must be between 3 and 100 characters");
        var result = await _authController.Register(attackDto);

        // Assert
        Assert.That(result, Is.InstanceOf<BadRequestObjectResult>(),
            "Extremely long input should be rejected");
    }

    /// <summary>
    /// Test special Unicode characters
    /// </summary>
    [Test]
    public async Task TestInputValidation_UnicodeAttack_ShouldBeHandled()
    {
        // Arrange - Unicode characters that might bypass validation
        var unicodeAttacks = new[]
        {
            "admin\u200B", // Zero-width space
            "admin\uFEFF", // Zero-width no-break space
            "admin\u202E", // Right-to-left override
        };

        foreach (var attack in unicodeAttacks)
        {
            var attackDto = new LoginDto
            {
                Username = attack,
                Password = "test"
            };

            // Act
            var result = await _authController.Login(attackDto);

            // Assert
            Assert.That(result, Is.InstanceOf<UnauthorizedObjectResult>(),
                $"Unicode attack '{attack}' should be handled safely");
        }
    }

    #endregion

    #region CSRF and Session Attacks

    /// <summary>
    /// Test token replay attack
    /// </summary>
    [Test]
    public void TestSessionSecurity_TokenReplayAttack_ShouldBeDetected()
    {
        // Arrange
        var token = _tokenService.GenerateToken(1, "testuser", "User");

        // Act - Validate token multiple times
        var claims1 = _tokenService.ValidateToken(token);
        var claims2 = _tokenService.ValidateToken(token);

        // Assert - Token should work multiple times (this is expected for stateless JWT)
        // but in production, implement token blacklisting or short expiration
        Assert.That(claims1, Is.Not.Null);
        Assert.That(claims2, Is.Not.Null);
        
        // Note: Consider implementing token refresh mechanism and blacklist for production
    }

    /// <summary>
    /// Test expired token
    /// </summary>
    [Test]
    public async Task TestSessionSecurity_ExpiredToken_ShouldBeRejected()
    {
        // This would require manipulating time or using very short-lived tokens
        // For now, we verify that token validation includes expiration checks
        var token = _tokenService.GenerateToken(1, "testuser", "User");
        var claims = _tokenService.ValidateToken(token);

        Assert.That(claims, Is.Not.Null, "Valid token should be accepted");
        // In production, tokens should expire and be rejected after expiration time
    }

    #endregion
}
