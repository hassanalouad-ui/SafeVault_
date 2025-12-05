using NUnit.Framework;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Moq;
using SafeVault.Controllers;
using SafeVault.Data;
using SafeVault.DTOs;
using SafeVault.Services;

namespace SafeVault.Tests;

/// <summary>
/// Comprehensive tests for authentication functionality
/// Tests registration, login, password hashing, and token generation
/// </summary>
[TestFixture]
public class TestAuthentication
{
    private ApplicationDbContext _context = null!;
    private AuthController _controller = null!;
    private IPasswordHasher _passwordHasher = null!;
    private ITokenService _tokenService = null!;
    private ILogger<AuthController> _logger = null!;

    [SetUp]
    public void Setup()
    {
        // Create in-memory database
        var options = new DbContextOptionsBuilder<ApplicationDbContext>()
            .UseInMemoryDatabase(databaseName: $"TestAuthDb_{Guid.NewGuid()}")
            .Options;

        _context = new ApplicationDbContext(options);

        // Create password hasher
        _passwordHasher = new PasswordHasher();

        // Create mock configuration for JWT
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string>
            {
                {"JwtSettings:SecretKey", "YourVerySecureSecretKeyThatIsAtLeast32CharactersLongForTesting!@#$"},
                {"JwtSettings:Issuer", "SafeVaultTest"},
                {"JwtSettings:Audience", "SafeVaultTestUsers"},
                {"JwtSettings:ExpirationMinutes", "60"}
            }!)
            .Build();

        // Create token service
        var tokenLogger = new Mock<ILogger<TokenService>>();
        _tokenService = new TokenService(configuration, tokenLogger.Object);

        // Mock logger
        var logger = new Mock<ILogger<AuthController>>();
        _logger = logger.Object;

        // Create controller
        _controller = new AuthController(_context, _passwordHasher, _tokenService, _logger);
    }

    [TearDown]
    public void TearDown()
    {
        _context?.Database.EnsureDeleted();
        _context?.Dispose();
    }

    #region Registration Tests

    /// <summary>
    /// Test successful user registration
    /// </summary>
    [Test]
    public async Task TestRegistration_ValidUser_ShouldSucceed()
    {
        // Arrange
        var registerDto = new RegisterDto
        {
            Username = "testuser",
            Email = "test@example.com",
            Password = "Test@1234",
            ConfirmPassword = "Test@1234"
        };

        // Act
        var result = await _controller.Register(registerDto);

        // Assert
        Assert.That(result, Is.InstanceOf<OkObjectResult>(), "Valid registration should return OkResult");
        
        var okResult = result as OkObjectResult;
        Assert.That(okResult, Is.Not.Null);
        Assert.That(okResult.Value, Is.InstanceOf<AuthResponseDto>());

        var response = okResult.Value as AuthResponseDto;
        Assert.That(response!.Username, Is.EqualTo("testuser"));
        Assert.That(response.Token, Is.Not.Empty);
        Assert.That(response.Role, Is.EqualTo("User"));

        // Verify user was created in database
        var user = await _context.Users.FirstOrDefaultAsync(u => u.Username == "testuser");
        Assert.That(user, Is.Not.Null);
        Assert.That(user!.Email, Is.EqualTo("test@example.com"));
    }

    /// <summary>
    /// Test registration with duplicate username
    /// </summary>
    [Test]
    public async Task TestRegistration_DuplicateUsername_ShouldFail()
    {
        // Arrange - Create first user
        var user = new SafeVault.Models.User
        {
            Username = "existinguser",
            Email = "existing@example.com",
            PasswordHash = _passwordHasher.HashPassword("Test@1234"),
            Role = "User"
        };
        _context.Users.Add(user);
        await _context.SaveChangesAsync();

        var registerDto = new RegisterDto
        {
            Username = "existinguser",
            Email = "new@example.com",
            Password = "Test@1234",
            ConfirmPassword = "Test@1234"
        };

        // Act
        var result = await _controller.Register(registerDto);

        // Assert
        Assert.That(result, Is.InstanceOf<ConflictObjectResult>(), 
            "Duplicate username should return Conflict");
    }

    /// <summary>
    /// Test registration with weak password
    /// </summary>
    [Test]
    public async Task TestRegistration_WeakPassword_ShouldFail()
    {
        // Arrange
        var registerDto = new RegisterDto
        {
            Username = "testuser",
            Email = "test@example.com",
            Password = "weak",
            ConfirmPassword = "weak"
        };

        // Act
        _controller.ModelState.AddModelError("Password", "Password must be at least 8 characters");
        var result = await _controller.Register(registerDto);

        // Assert
        Assert.That(result, Is.InstanceOf<BadRequestObjectResult>(),
            "Weak password should be rejected");
    }

    #endregion

    #region Login Tests

    /// <summary>
    /// Test successful login with valid credentials
    /// </summary>
    [Test]
    public async Task TestLogin_ValidCredentials_ShouldSucceed()
    {
        // Arrange - Create user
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

        var loginDto = new LoginDto
        {
            Username = "testuser",
            Password = "Test@1234"
        };

        // Act
        var result = await _controller.Login(loginDto);

        // Assert
        Assert.That(result, Is.InstanceOf<OkObjectResult>(), "Valid login should succeed");
        
        var okResult = result as OkObjectResult;
        var response = okResult!.Value as AuthResponseDto;
        
        Assert.That(response, Is.Not.Null);
        Assert.That(response!.Username, Is.EqualTo("testuser"));
        Assert.That(response.Token, Is.Not.Empty);
        Assert.That(response.Role, Is.EqualTo("User"));

        // Verify last login was updated
        var updatedUser = await _context.Users.FindAsync(user.UserID);
        Assert.That(updatedUser!.LastLogin, Is.Not.Null);
    }

    /// <summary>
    /// Test login with invalid username
    /// </summary>
    [Test]
    public async Task TestLogin_InvalidUsername_ShouldFail()
    {
        // Arrange
        var loginDto = new LoginDto
        {
            Username = "nonexistent",
            Password = "Test@1234"
        };

        // Act
        var result = await _controller.Login(loginDto);

        // Assert
        Assert.That(result, Is.InstanceOf<UnauthorizedObjectResult>(),
            "Login with invalid username should fail");
    }

    /// <summary>
    /// Test login with invalid password
    /// </summary>
    [Test]
    public async Task TestLogin_InvalidPassword_ShouldFail()
    {
        // Arrange - Create user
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

        var loginDto = new LoginDto
        {
            Username = "testuser",
            Password = "WrongPassword@123"
        };

        // Act
        var result = await _controller.Login(loginDto);

        // Assert
        Assert.That(result, Is.InstanceOf<UnauthorizedObjectResult>(),
            "Login with invalid password should fail");
    }

    /// <summary>
    /// Test login with inactive account
    /// </summary>
    [Test]
    public async Task TestLogin_InactiveAccount_ShouldFail()
    {
        // Arrange - Create inactive user
        var user = new SafeVault.Models.User
        {
            Username = "inactiveuser",
            Email = "inactive@example.com",
            PasswordHash = _passwordHasher.HashPassword("Test@1234"),
            Role = "User",
            IsActive = false
        };
        _context.Users.Add(user);
        await _context.SaveChangesAsync();

        var loginDto = new LoginDto
        {
            Username = "inactiveuser",
            Password = "Test@1234"
        };

        // Act
        var result = await _controller.Login(loginDto);

        // Assert
        Assert.That(result, Is.InstanceOf<UnauthorizedObjectResult>(),
            "Login with inactive account should fail");
    }

    #endregion

    #region Password Hashing Tests

    /// <summary>
    /// Test password hashing produces different hashes for same password
    /// </summary>
    [Test]
    public void TestPasswordHashing_SamePassword_DifferentHashes()
    {
        // Arrange
        var password = "Test@1234";

        // Act
        var hash1 = _passwordHasher.HashPassword(password);
        var hash2 = _passwordHasher.HashPassword(password);

        // Assert
        Assert.That(hash1, Is.Not.EqualTo(hash2), 
            "Same password should produce different hashes (due to random salt)");
        
        Assert.That(_passwordHasher.VerifyPassword(password, hash1), Is.True);
        Assert.That(_passwordHasher.VerifyPassword(password, hash2), Is.True);
    }

    /// <summary>
    /// Test password verification rejects wrong password
    /// </summary>
    [Test]
    public void TestPasswordHashing_WrongPassword_ShouldFail()
    {
        // Arrange
        var password = "Test@1234";
        var hash = _passwordHasher.HashPassword(password);

        // Act & Assert
        Assert.That(_passwordHasher.VerifyPassword("WrongPassword", hash), Is.False);
    }

    /// <summary>
    /// Test password hashing with empty password
    /// </summary>
    [Test]
    public void TestPasswordHashing_EmptyPassword_ShouldThrow()
    {
        // Act & Assert
        Assert.Throws<ArgumentException>(() => _passwordHasher.HashPassword(""));
    }

    #endregion

    #region Token Generation Tests

    /// <summary>
    /// Test JWT token generation
    /// </summary>
    [Test]
    public void TestTokenGeneration_ValidUser_ShouldGenerateToken()
    {
        // Arrange
        int userId = 1;
        string username = "testuser";
        string role = "User";

        // Act
        var token = _tokenService.GenerateToken(userId, username, role);

        // Assert
        Assert.That(token, Is.Not.Null.And.Not.Empty);
        
        // Validate token
        var claims = _tokenService.ValidateToken(token);
        Assert.That(claims, Is.Not.Null);
        Assert.That(claims!.Identity!.Name, Is.EqualTo(username));
    }

    /// <summary>
    /// Test token validation with invalid token
    /// </summary>
    [Test]
    public void TestTokenValidation_InvalidToken_ShouldFail()
    {
        // Arrange
        var invalidToken = "invalid.token.here";

        // Act
        var claims = _tokenService.ValidateToken(invalidToken);

        // Assert
        Assert.That(claims, Is.Null, "Invalid token should not be validated");
    }

    #endregion

    #region Security Tests

    /// <summary>
    /// Test that passwords are never stored in plain text
    /// </summary>
    [Test]
    public async Task TestSecurity_PasswordsAreHashed()
    {
        // Arrange
        var registerDto = new RegisterDto
        {
            Username = "secureuser",
            Email = "secure@example.com",
            Password = "SecurePass@123",
            ConfirmPassword = "SecurePass@123"
        };

        // Act
        await _controller.Register(registerDto);

        // Assert
        var user = await _context.Users.FirstOrDefaultAsync(u => u.Username == "secureuser");
        Assert.That(user, Is.Not.Null);
        Assert.That(user!.PasswordHash, Is.Not.EqualTo("SecurePass@123"),
            "Password should be hashed, not stored in plain text");
        Assert.That(user.PasswordHash, Does.Contain("."), 
            "Argon2 hash should contain salt.hash format");
    }

    /// <summary>
    /// Test timing attack resistance in password verification
    /// </summary>
    [Test]
    public void TestSecurity_ConstantTimeComparison()
    {
        // Arrange
        var password = "Test@1234";
        var hash = _passwordHasher.HashPassword(password);

        // Act - Measure time for correct and incorrect passwords
        var sw1 = System.Diagnostics.Stopwatch.StartNew();
        _passwordHasher.VerifyPassword(password, hash);
        sw1.Stop();

        var sw2 = System.Diagnostics.Stopwatch.StartNew();
        _passwordHasher.VerifyPassword("WrongPassword@123", hash);
        sw2.Stop();

        // Assert - Times should be similar (within reasonable threshold)
        // This is a basic check; sophisticated timing attacks need more analysis
        var timeDiff = Math.Abs(sw1.ElapsedMilliseconds - sw2.ElapsedMilliseconds);
        Assert.That(timeDiff, Is.LessThan(100), 
            "Password verification should use constant-time comparison");
    }

    #endregion
}
