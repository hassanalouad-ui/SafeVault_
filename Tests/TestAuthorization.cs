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
using System.Security.Claims;
using Microsoft.AspNetCore.Http;

namespace SafeVault.Tests;

/// <summary>
/// Comprehensive tests for authorization and role-based access control (RBAC)
/// Tests admin privileges, role management, and access restrictions
/// </summary>
[TestFixture]
public class TestAuthorization
{
    private ApplicationDbContext _context = null!;
    private AuthController _controller = null!;
    private IPasswordHasher _passwordHasher = null!;
    private ITokenService _tokenService = null!;

    [SetUp]
    public void Setup()
    {
        // Create in-memory database
        var options = new DbContextOptionsBuilder<ApplicationDbContext>()
            .UseInMemoryDatabase(databaseName: $"TestAuthzDb_{Guid.NewGuid()}")
            .Options;

        _context = new ApplicationDbContext(options);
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

        var tokenLogger = new Mock<ILogger<TokenService>>();
        _tokenService = new TokenService(configuration, tokenLogger.Object);

        var logger = new Mock<ILogger<AuthController>>();
        _controller = new AuthController(_context, _passwordHasher, _tokenService, logger.Object);
    }

    [TearDown]
    public void TearDown()
    {
        _context?.Database.EnsureDeleted();
        _context?.Dispose();
    }

    #region Role Assignment Tests

    /// <summary>
    /// Test new users get default "User" role
    /// </summary>
    [Test]
    public async Task TestRoleAssignment_NewUser_GetsDefaultRole()
    {
        // Arrange
        var registerDto = new RegisterDto
        {
            Username = "newuser",
            Email = "new@example.com",
            Password = "Test@1234",
            ConfirmPassword = "Test@1234"
        };

        // Act
        await _controller.Register(registerDto);

        // Assert
        var user = await _context.Users.FirstOrDefaultAsync(u => u.Username == "newuser");
        Assert.That(user, Is.Not.Null);
        Assert.That(user!.Role, Is.EqualTo("User"), "New users should have 'User' role by default");
    }

    /// <summary>
    /// Test admin can change user roles
    /// </summary>
    [Test]
    public async Task TestRoleManagement_AdminCanChangeRoles()
    {
        // Arrange - Create admin and user
        var admin = new SafeVault.Models.User
        {
            Username = "admin",
            Email = "admin@example.com",
            PasswordHash = _passwordHasher.HashPassword("Admin@123"),
            Role = "Admin",
            IsActive = true
        };
        var user = new SafeVault.Models.User
        {
            Username = "user",
            Email = "user@example.com",
            PasswordHash = _passwordHasher.HashPassword("User@123"),
            Role = "User",
            IsActive = true
        };
        _context.Users.AddRange(admin, user);
        await _context.SaveChangesAsync();

        // Set admin context
        SetUserContext(admin.UserID, admin.Username, admin.Role);

        var changeRoleDto = new ChangeRoleDto
        {
            UserId = user.UserID,
            Role = "Admin"
        };

        // Act
        var result = await _controller.ChangeRole(changeRoleDto);

        // Assert
        Assert.That(result, Is.InstanceOf<OkObjectResult>(), "Admin should be able to change roles");
        
        var updatedUser = await _context.Users.FindAsync(user.UserID);
        Assert.That(updatedUser!.Role, Is.EqualTo("Admin"));
    }

    /// <summary>
    /// Test admin cannot demote themselves
    /// </summary>
    [Test]
    public async Task TestRoleManagement_AdminCannotDemoteThemselves()
    {
        // Arrange
        var admin = new SafeVault.Models.User
        {
            Username = "admin",
            Email = "admin@example.com",
            PasswordHash = _passwordHasher.HashPassword("Admin@123"),
            Role = "Admin",
            IsActive = true
        };
        _context.Users.Add(admin);
        await _context.SaveChangesAsync();

        SetUserContext(admin.UserID, admin.Username, admin.Role);

        var changeRoleDto = new ChangeRoleDto
        {
            UserId = admin.UserID,
            Role = "User"
        };

        // Act
        var result = await _controller.ChangeRole(changeRoleDto);

        // Assert
        Assert.That(result, Is.InstanceOf<BadRequestObjectResult>(),
            "Admin should not be able to demote themselves");
    }

    #endregion

    #region Account Management Tests

    /// <summary>
    /// Test admin can deactivate user accounts
    /// </summary>
    [Test]
    public async Task TestAccountManagement_AdminCanDeactivateUsers()
    {
        // Arrange
        var admin = new SafeVault.Models.User
        {
            Username = "admin",
            Email = "admin@example.com",
            PasswordHash = _passwordHasher.HashPassword("Admin@123"),
            Role = "Admin",
            IsActive = true
        };
        var user = new SafeVault.Models.User
        {
            Username = "user",
            Email = "user@example.com",
            PasswordHash = _passwordHasher.HashPassword("User@123"),
            Role = "User",
            IsActive = true
        };
        _context.Users.AddRange(admin, user);
        await _context.SaveChangesAsync();

        SetUserContext(admin.UserID, admin.Username, admin.Role);

        // Act
        var result = await _controller.DeactivateUser(user.UserID);

        // Assert
        Assert.That(result, Is.InstanceOf<OkObjectResult>(), "Admin should be able to deactivate users");
        
        var deactivatedUser = await _context.Users.FindAsync(user.UserID);
        Assert.That(deactivatedUser!.IsActive, Is.False);
    }

    /// <summary>
    /// Test admin cannot deactivate themselves
    /// </summary>
    [Test]
    public async Task TestAccountManagement_AdminCannotDeactivateThemselves()
    {
        // Arrange
        var admin = new SafeVault.Models.User
        {
            Username = "admin",
            Email = "admin@example.com",
            PasswordHash = _passwordHasher.HashPassword("Admin@123"),
            Role = "Admin",
            IsActive = true
        };
        _context.Users.Add(admin);
        await _context.SaveChangesAsync();

        SetUserContext(admin.UserID, admin.Username, admin.Role);

        // Act
        var result = await _controller.DeactivateUser(admin.UserID);

        // Assert
        Assert.That(result, Is.InstanceOf<BadRequestObjectResult>(),
            "Admin should not be able to deactivate themselves");
    }

    /// <summary>
    /// Test login fails for deactivated accounts
    /// </summary>
    [Test]
    public async Task TestAccountManagement_DeactivatedUserCannotLogin()
    {
        // Arrange
        var user = new SafeVault.Models.User
        {
            Username = "deactivated",
            Email = "deactivated@example.com",
            PasswordHash = _passwordHasher.HashPassword("User@123"),
            Role = "User",
            IsActive = false
        };
        _context.Users.Add(user);
        await _context.SaveChangesAsync();

        var loginDto = new LoginDto
        {
            Username = "deactivated",
            Password = "User@123"
        };

        // Act
        var result = await _controller.Login(loginDto);

        // Assert
        Assert.That(result, Is.InstanceOf<UnauthorizedObjectResult>(),
            "Deactivated users should not be able to login");
    }

    #endregion

    #region Access Control Tests

    /// <summary>
    /// Test admin can view all users
    /// </summary>
    [Test]
    public async Task TestAccessControl_AdminCanViewAllUsers()
    {
        // Arrange
        var admin = new SafeVault.Models.User
        {
            Username = "admin",
            Email = "admin@example.com",
            PasswordHash = _passwordHasher.HashPassword("Admin@123"),
            Role = "Admin",
            IsActive = true
        };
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
        _context.Users.AddRange(admin, user1, user2);
        await _context.SaveChangesAsync();

        SetUserContext(admin.UserID, admin.Username, admin.Role);

        // Act
        var result = await _controller.GetAllUsers();

        // Assert
        Assert.That(result, Is.InstanceOf<OkObjectResult>(), "Admin should be able to view all users");
        
        var okResult = result as OkObjectResult;
        var users = okResult!.Value as List<object>;
        Assert.That(users, Is.Not.Null);
        Assert.That(users!.Count, Is.GreaterThanOrEqualTo(3));
    }

    /// <summary>
    /// Test authenticated user can view their own profile
    /// </summary>
    [Test]
    public async Task TestAccessControl_UserCanViewOwnProfile()
    {
        // Arrange
        var user = new SafeVault.Models.User
        {
            Username = "testuser",
            Email = "test@example.com",
            PasswordHash = _passwordHasher.HashPassword("User@123"),
            Role = "User",
            IsActive = true
        };
        _context.Users.Add(user);
        await _context.SaveChangesAsync();

        SetUserContext(user.UserID, user.Username, user.Role);

        // Act
        var result = await _controller.GetProfile();

        // Assert
        Assert.That(result, Is.InstanceOf<OkObjectResult>(), "User should be able to view their own profile");
    }

    #endregion

    #region Token-Based Authorization Tests

    /// <summary>
    /// Test JWT token contains correct role claim
    /// </summary>
    [Test]
    public void TestTokenAuthorization_TokenContainsRoleClaim()
    {
        // Arrange
        var userId = 1;
        var username = "testuser";
        var role = "Admin";

        // Act
        var token = _tokenService.GenerateToken(userId, username, role);
        var claims = _tokenService.ValidateToken(token);

        // Assert
        Assert.That(claims, Is.Not.Null);
        var roleClaim = claims!.FindFirst(ClaimTypes.Role);
        Assert.That(roleClaim, Is.Not.Null);
        Assert.That(roleClaim!.Value, Is.EqualTo("Admin"));
    }

    /// <summary>
    /// Test token validation for different roles
    /// </summary>
    [Test]
    public void TestTokenAuthorization_DifferentRolesInTokens()
    {
        // Arrange & Act
        var userToken = _tokenService.GenerateToken(1, "user", "User");
        var adminToken = _tokenService.GenerateToken(2, "admin", "Admin");

        var userClaims = _tokenService.ValidateToken(userToken);
        var adminClaims = _tokenService.ValidateToken(adminToken);

        // Assert
        Assert.That(userClaims!.FindFirst(ClaimTypes.Role)!.Value, Is.EqualTo("User"));
        Assert.That(adminClaims!.FindFirst(ClaimTypes.Role)!.Value, Is.EqualTo("Admin"));
    }

    #endregion

    #region Security Tests

    /// <summary>
    /// Test role validation accepts only valid roles
    /// </summary>
    [Test]
    public async Task TestSecurity_OnlyValidRolesAccepted()
    {
        // Arrange
        var admin = new SafeVault.Models.User
        {
            Username = "admin",
            Email = "admin@example.com",
            PasswordHash = _passwordHasher.HashPassword("Admin@123"),
            Role = "Admin",
            IsActive = true
        };
        var user = new SafeVault.Models.User
        {
            Username = "user",
            Email = "user@example.com",
            PasswordHash = _passwordHasher.HashPassword("User@123"),
            Role = "User",
            IsActive = true
        };
        _context.Users.AddRange(admin, user);
        await _context.SaveChangesAsync();

        SetUserContext(admin.UserID, admin.Username, admin.Role);

        var changeRoleDto = new ChangeRoleDto
        {
            UserId = user.UserID,
            Role = "SuperUser" // Invalid role
        };

        // Act
        _controller.ModelState.AddModelError("Role", "Role must be either 'User' or 'Admin'");
        var result = await _controller.ChangeRole(changeRoleDto);

        // Assert
        Assert.That(result, Is.InstanceOf<BadRequestObjectResult>(),
            "Invalid roles should be rejected");
    }

    /// <summary>
    /// Test privilege escalation prevention
    /// </summary>
    [Test]
    public async Task TestSecurity_PrivilegeEscalationPrevented()
    {
        // This test ensures users cannot escalate their own privileges
        // In a full implementation, you would test:
        // 1. Users cannot access admin-only endpoints
        // 2. Users cannot modify their own role
        // 3. Token tampering is detected and rejected

        // Arrange
        var user = new SafeVault.Models.User
        {
            Username = "user",
            Email = "user@example.com",
            PasswordHash = _passwordHasher.HashPassword("User@123"),
            Role = "User",
            IsActive = true
        };
        _context.Users.Add(user);
        await _context.SaveChangesAsync();

        // Create a token with User role
        var token = _tokenService.GenerateToken(user.UserID, user.Username, user.Role);
        var claims = _tokenService.ValidateToken(token);

        // Assert
        Assert.That(claims!.FindFirst(ClaimTypes.Role)!.Value, Is.EqualTo("User"));
        Assert.That(claims.FindFirst(ClaimTypes.Role)!.Value, Is.Not.EqualTo("Admin"),
            "User token should not have Admin role");
    }

    #endregion

    #region Helper Methods

    /// <summary>
    /// Sets the HTTP context with user claims for testing
    /// </summary>
    private void SetUserContext(int userId, string username, string role)
    {
        var claims = new List<Claim>
        {
            new Claim(ClaimTypes.NameIdentifier, userId.ToString()),
            new Claim(ClaimTypes.Name, username),
            new Claim(ClaimTypes.Role, role)
        };

        var identity = new ClaimsIdentity(claims, "TestAuth");
        var claimsPrincipal = new ClaimsPrincipal(identity);

        var httpContext = new DefaultHttpContext
        {
            User = claimsPrincipal
        };

        _controller.ControllerContext = new ControllerContext
        {
            HttpContext = httpContext
        };
    }

    #endregion
}
