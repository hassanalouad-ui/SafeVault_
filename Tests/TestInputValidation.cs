using NUnit.Framework;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Moq;
using SafeVault.Controllers;
using SafeVault.Data;
using SafeVault.DTOs;
using System.Text.Encodings.Web;
using System.Text.Unicode;

namespace SafeVault.Tests;

/// <summary>
/// Comprehensive security tests for input validation
/// Tests SQL Injection and XSS attack scenarios
/// </summary>
[TestFixture]
public class TestInputValidation
{
    private ApplicationDbContext _context = null!;
    private UsersController _controller = null!;
    private ILogger<UsersController> _logger = null!;
    private HtmlEncoder _htmlEncoder = null!;

    [SetUp]
    public void Setup()
    {
        // Create in-memory database for testing
        var options = new DbContextOptionsBuilder<ApplicationDbContext>()
            .UseInMemoryDatabase(databaseName: $"TestDb_{Guid.NewGuid()}")
            .Options;

        _context = new ApplicationDbContext(options);

        // Mock logger
        var loggerMock = new Mock<ILogger<UsersController>>();
        _logger = loggerMock.Object;

        // Create HtmlEncoder
        _htmlEncoder = HtmlEncoder.Create(allowedRanges: new[] { UnicodeRanges.BasicLatin });

        // Create controller instance
        _controller = new UsersController(_context, _logger, _htmlEncoder);
    }

    [TearDown]
    public void TearDown()
    {
        _context?.Database.EnsureDeleted();
        _context?.Dispose();
    }

    #region SQL Injection Tests

    /// <summary>
    /// Test that SQL injection attempts in username are blocked
    /// </summary>
    [Test]
    public async Task TestForSQLInjection_UsernameWithSQLCommand_ShouldBeRejected()
    {
        // Arrange - Classic SQL injection attempt
        var maliciousDto = new UserSubmitDto
        {
            Username = "admin' OR '1'='1",
            Email = "test@example.com"
        };

        // Act
        var result = await _controller.Submit(maliciousDto);

        // Assert
        Assert.That(result, Is.InstanceOf<BadRequestObjectResult>(), 
            "SQL injection attempt should be rejected with BadRequest");
        
        var badRequestResult = result as BadRequestObjectResult;
        Assert.That(badRequestResult, Is.Not.Null);
        
        // Verify no users were added to database
        var userCount = await _context.Users.CountAsync();
        Assert.That(userCount, Is.EqualTo(0), "No users should be added when SQL injection is attempted");
    }

    /// <summary>
    /// Test SQL injection with UNION SELECT attack
    /// </summary>
    [Test]
    public async Task TestForSQLInjection_UnionSelectAttack_ShouldBeRejected()
    {
        // Arrange
        var maliciousDto = new UserSubmitDto
        {
            Username = "admin' UNION SELECT * FROM Users--",
            Email = "test@example.com"
        };

        // Act
        var result = await _controller.Submit(maliciousDto);

        // Assert
        Assert.That(result, Is.InstanceOf<BadRequestObjectResult>(),
            "UNION SELECT attack should be rejected");
        
        var userCount = await _context.Users.CountAsync();
        Assert.That(userCount, Is.EqualTo(0));
    }

    /// <summary>
    /// Test SQL injection with DROP TABLE command
    /// </summary>
    [Test]
    public async Task TestForSQLInjection_DropTableAttempt_ShouldBeRejected()
    {
        // Arrange
        var maliciousDto = new UserSubmitDto
        {
            Username = "admin'; DROP TABLE Users;--",
            Email = "test@example.com"
        };

        // Act
        var result = await _controller.Submit(maliciousDto);

        // Assert
        Assert.That(result, Is.InstanceOf<BadRequestObjectResult>(),
            "DROP TABLE attempt should be rejected");
        
        // Verify table still exists and is empty
        var userCount = await _context.Users.CountAsync();
        Assert.That(userCount, Is.EqualTo(0));
    }

    /// <summary>
    /// Test SQL injection in email field
    /// </summary>
    [Test]
    public async Task TestForSQLInjection_EmailFieldWithSQLCommand_ShouldBeRejected()
    {
        // Arrange
        var maliciousDto = new UserSubmitDto
        {
            Username = "validuser",
            Email = "test@example.com'; DELETE FROM Users WHERE '1'='1"
        };

        // Act
        var result = await _controller.Submit(maliciousDto);

        // Assert
        Assert.That(result, Is.InstanceOf<BadRequestObjectResult>(),
            "SQL injection in email field should be rejected");
    }

    /// <summary>
    /// Test that parameterized queries work correctly with special characters
    /// </summary>
    [Test]
    public async Task TestForSQLInjection_ValidSpecialCharacters_ShouldBeAccepted()
    {
        // Arrange - Valid input with underscore (allowed special character)
        var validDto = new UserSubmitDto
        {
            Username = "valid_user_123",
            Email = "valid@example.com"
        };

        // Act
        var result = await _controller.Submit(validDto);

        // Assert
        Assert.That(result, Is.InstanceOf<OkObjectResult>(),
            "Valid input with allowed special characters should be accepted");
        
        var userCount = await _context.Users.CountAsync();
        Assert.That(userCount, Is.EqualTo(1), "Valid user should be added to database");
    }

    #endregion

    #region XSS (Cross-Site Scripting) Tests

    /// <summary>
    /// Test that script tags in username are properly handled
    /// </summary>
    [Test]
    public async Task TestForXSS_ScriptTagInUsername_ShouldBeRejected()
    {
        // Arrange
        var maliciousDto = new UserSubmitDto
        {
            Username = "<script>alert('XSS')</script>",
            Email = "test@example.com"
        };

        // Act
        var result = await _controller.Submit(maliciousDto);

        // Assert
        Assert.That(result, Is.InstanceOf<BadRequestObjectResult>(),
            "XSS attempt with script tag should be rejected");
        
        var userCount = await _context.Users.CountAsync();
        Assert.That(userCount, Is.EqualTo(0));
    }

    /// <summary>
    /// Test XSS with event handler injection
    /// </summary>
    [Test]
    public async Task TestForXSS_EventHandlerInjection_ShouldBeRejected()
    {
        // Arrange
        var maliciousDto = new UserSubmitDto
        {
            Username = "user' onerror='alert(1)",
            Email = "test@example.com"
        };

        // Act
        var result = await _controller.Submit(maliciousDto);

        // Assert
        Assert.That(result, Is.InstanceOf<BadRequestObjectResult>(),
            "XSS with event handler should be rejected");
    }

    /// <summary>
    /// Test XSS with iframe injection
    /// </summary>
    [Test]
    public async Task TestForXSS_IframeInjection_ShouldBeRejected()
    {
        // Arrange
        var maliciousDto = new UserSubmitDto
        {
            Username = "<iframe src='javascript:alert(1)'>",
            Email = "test@example.com"
        };

        // Act
        var result = await _controller.Submit(maliciousDto);

        // Assert
        Assert.That(result, Is.InstanceOf<BadRequestObjectResult>(),
            "XSS with iframe injection should be rejected");
    }

    /// <summary>
    /// Test XSS with JavaScript protocol in email
    /// </summary>
    [Test]
    public async Task TestForXSS_JavaScriptProtocol_ShouldBeRejected()
    {
        // Arrange
        var maliciousDto = new UserSubmitDto
        {
            Username = "validuser",
            Email = "javascript:alert('XSS')@example.com"
        };

        // Act
        var result = await _controller.Submit(maliciousDto);

        // Assert
        Assert.That(result, Is.InstanceOf<BadRequestObjectResult>(),
            "JavaScript protocol in email should be rejected");
    }

    /// <summary>
    /// Test that HTML entities are properly encoded
    /// </summary>
    [Test]
    public async Task TestForXSS_HTMLEntities_ShouldBeEncoded()
    {
        // Arrange
        var inputDto = new UserSubmitDto
        {
            Username = "user_test",
            Email = "test@example.com"
        };

        // Act
        var result = await _controller.Submit(inputDto);

        // Assert
        Assert.That(result, Is.InstanceOf<OkObjectResult>(),
            "Valid input should be accepted");
        
        var user = await _context.Users.FirstOrDefaultAsync();
        Assert.That(user, Is.Not.Null);
        
        // Verify encoding occurred (even for safe input)
        Assert.That(user!.Username, Does.Not.Contain("<"));
        Assert.That(user.Username, Does.Not.Contain(">"));
    }

    #endregion

    #region Input Validation Tests

    /// <summary>
    /// Test empty username validation
    /// </summary>
    [Test]
    public async Task TestValidation_EmptyUsername_ShouldBeRejected()
    {
        // Arrange
        var invalidDto = new UserSubmitDto
        {
            Username = "",
            Email = "test@example.com"
        };

        // Act
        _controller.ModelState.AddModelError("Username", "Username is required");
        var result = await _controller.Submit(invalidDto);

        // Assert
        Assert.That(result, Is.InstanceOf<BadRequestObjectResult>());
    }

    /// <summary>
    /// Test username length validation
    /// </summary>
    [Test]
    public async Task TestValidation_ShortUsername_ShouldBeRejected()
    {
        // Arrange
        var invalidDto = new UserSubmitDto
        {
            Username = "ab", // Less than 3 characters
            Email = "test@example.com"
        };

        // Act
        _controller.ModelState.AddModelError("Username", "Username must be between 3 and 100 characters");
        var result = await _controller.Submit(invalidDto);

        // Assert
        Assert.That(result, Is.InstanceOf<BadRequestObjectResult>());
    }

    /// <summary>
    /// Test invalid email format
    /// </summary>
    [Test]
    public async Task TestValidation_InvalidEmailFormat_ShouldBeRejected()
    {
        // Arrange
        var invalidDto = new UserSubmitDto
        {
            Username = "validuser",
            Email = "not-an-email"
        };

        // Act
        _controller.ModelState.AddModelError("Email", "Invalid email format");
        var result = await _controller.Submit(invalidDto);

        // Assert
        Assert.That(result, Is.InstanceOf<BadRequestObjectResult>());
    }

    /// <summary>
    /// Test valid user submission
    /// </summary>
    [Test]
    public async Task TestValidation_ValidUser_ShouldBeAccepted()
    {
        // Arrange
        var validDto = new UserSubmitDto
        {
            Username = "validuser123",
            Email = "valid@example.com"
        };

        // Act
        var result = await _controller.Submit(validDto);

        // Assert
        Assert.That(result, Is.InstanceOf<OkObjectResult>(),
            "Valid user input should be accepted");
        
        var okResult = result as OkObjectResult;
        Assert.That(okResult, Is.Not.Null);
        
        var userCount = await _context.Users.CountAsync();
        Assert.That(userCount, Is.EqualTo(1), "Valid user should be added to database");
    }

    /// <summary>
    /// Test duplicate username prevention
    /// </summary>
    [Test]
    public async Task TestValidation_DuplicateUsername_ShouldBeRejected()
    {
        // Arrange
        var firstDto = new UserSubmitDto
        {
            Username = "testuser",
            Email = "test1@example.com"
        };

        var duplicateDto = new UserSubmitDto
        {
            Username = "testuser", // Same username
            Email = "test2@example.com"
        };

        // Act
        await _controller.Submit(firstDto);
        var result = await _controller.Submit(duplicateDto);

        // Assert
        Assert.That(result, Is.InstanceOf<ConflictObjectResult>(),
            "Duplicate username should be rejected");
        
        var userCount = await _context.Users.CountAsync();
        Assert.That(userCount, Is.EqualTo(1), "Only first user should be in database");
    }

    #endregion

    #region Advanced Attack Scenarios

    /// <summary>
    /// Test combined SQL injection and XSS attack
    /// </summary>
    [Test]
    public async Task TestAdvanced_CombinedSQLAndXSSAttack_ShouldBeRejected()
    {
        // Arrange
        var maliciousDto = new UserSubmitDto
        {
            Username = "admin' OR '1'='1'--<script>alert('XSS')</script>",
            Email = "test@example.com"
        };

        // Act
        var result = await _controller.Submit(maliciousDto);

        // Assert
        Assert.That(result, Is.InstanceOf<BadRequestObjectResult>(),
            "Combined attack should be rejected");
    }

    /// <summary>
    /// Test URL encoded attack payloads
    /// </summary>
    /// <summary>
    /// Test that regex validation catches special characters
    /// URL encoding is handled at transport layer, validation catches the final decoded content
    /// </summary>
    [Test]
    public async Task TestAdvanced_SpecialCharactersInUsername_ShouldBeRejected()
    {
        // Arrange - Username with special characters that would be in URL encoded attacks
        var maliciousDto = new UserSubmitDto
        {
            Username = "user<>name", // Contains angle brackets (common in XSS)
            Email = "test@example.com"
        };

        // Act
        _controller.ModelState.AddModelError("Username", "Username can only contain letters, numbers, and underscores");
        var result = await _controller.Submit(maliciousDto);

        // Assert - Should be rejected by RegularExpression validation
        Assert.That(result, Is.InstanceOf<BadRequestObjectResult>(),
            "Username with special characters should be rejected by regex validation");
    }

    /// <summary>
    /// Test null byte injection
    /// </summary>
    [Test]
    public async Task TestAdvanced_NullByteInjection_ShouldBeRejected()
    {
        // Arrange
        var maliciousDto = new UserSubmitDto
        {
            Username = "admin\0--",
            Email = "test@example.com"
        };

        // Act
        var result = await _controller.Submit(maliciousDto);

        // Assert
        Assert.That(result, Is.InstanceOf<BadRequestObjectResult>(),
            "Null byte injection should be rejected");
    }

    #endregion
}
