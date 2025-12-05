using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SafeVault.Data;
using SafeVault.DTOs;
using SafeVault.Models;
using System.Text.Encodings.Web;

namespace SafeVault.Controllers;

/// <summary>
/// Secure controller for handling user operations
/// Implements protection against SQL Injection and XSS attacks
/// </summary>
[ApiController]
[Route("api/[controller]")]
public class UsersController : ControllerBase
{
    private readonly ApplicationDbContext _context;
    private readonly ILogger<UsersController> _logger;
    private readonly HtmlEncoder _htmlEncoder;

    public UsersController(
        ApplicationDbContext context,
        ILogger<UsersController> logger,
        HtmlEncoder htmlEncoder)
    {
        _context = context;
        _logger = logger;
        _htmlEncoder = htmlEncoder;
    }

    /// <summary>
    /// Submit user data with comprehensive security validation
    /// Protection: SQL Injection (via parameterized queries), XSS (via encoding), Input validation
    /// </summary>
    [HttpPost("submit")]
    [Consumes("application/json")]
    [Produces("application/json")]
    public async Task<IActionResult> Submit([FromBody] UserSubmitDto userDto)
    {
        try
        {
            // 1. Model validation (automatic via attributes)
            if (!ModelState.IsValid)
            {
                _logger.LogWarning("Invalid model state for user submission");
                return BadRequest(new
                {
                    message = "Validation failed",
                    errors = ModelState.Values
                        .SelectMany(v => v.Errors)
                        .Select(e => _htmlEncoder.Encode(e.ErrorMessage))
                        .ToList()
                });
            }

            // 2. Additional security validation
            if (!IsValidInput(userDto.Username) || !IsValidEmail(userDto.Email))
            {
                _logger.LogWarning("Security validation failed for input");
                return BadRequest(new { message = "Invalid input detected" });
            }

            // 3. XSS Protection: Encode input before storing (defense in depth)
            // Note: Entity Framework uses parameterized queries by default, preventing SQL injection
            var user = new User
            {
                Username = _htmlEncoder.Encode(userDto.Username),
                Email = _htmlEncoder.Encode(userDto.Email),
                CreatedAt = DateTime.UtcNow,
                UpdatedAt = DateTime.UtcNow
            };

            // 4. Check for duplicate username or email (parameterized query via EF Core)
            var existingUser = await _context.Users
                .Where(u => u.Username == user.Username || u.Email == user.Email)
                .FirstOrDefaultAsync();

            if (existingUser != null)
            {
                _logger.LogWarning("Duplicate user attempted: {Username}", user.Username);
                return Conflict(new { message = "Username or email already exists" });
            }

            // 5. Save to database (SQL Injection protected via EF Core parameterization)
            _context.Users.Add(user);
            await _context.SaveChangesAsync();

            _logger.LogInformation("User created successfully: {UserID}", user.UserID);

            return Ok(new
            {
                message = "User registered successfully",
                userId = user.UserID,
                username = user.Username
            });
        }
        catch (DbUpdateException ex)
        {
            _logger.LogError(ex, "Database error during user submission");
            return StatusCode(500, new { message = "An error occurred while processing your request" });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Unexpected error during user submission");
            return StatusCode(500, new { message = "An unexpected error occurred" });
        }
    }

    /// <summary>
    /// Get all users (with XSS protection on output)
    /// Protected against SQL Injection via parameterized queries
    /// </summary>
    [HttpGet]
    public async Task<IActionResult> GetAll()
    {
        try
        {
            // Parameterized query via EF Core - SQL Injection protected
            var users = await _context.Users
                .Select(u => new
                {
                    u.UserID,
                    Username = u.Username,
                    Email = u.Email,
                    u.CreatedAt
                })
                .ToListAsync();

            return Ok(users);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving users");
            return StatusCode(500, new { message = "An error occurred while retrieving users" });
        }
    }

    /// <summary>
    /// Get user by ID with security validation
    /// Protected against SQL Injection via parameterized queries
    /// </summary>
    [HttpGet("{id}")]
    public async Task<IActionResult> GetById(int id)
    {
        try
        {
            // Input validation
            if (id <= 0)
            {
                return BadRequest(new { message = "Invalid user ID" });
            }

            // Parameterized query via EF Core - SQL Injection protected
            var user = await _context.Users
                .Where(u => u.UserID == id)
                .Select(u => new
                {
                    u.UserID,
                    Username = u.Username,
                    Email = u.Email,
                    u.CreatedAt
                })
                .FirstOrDefaultAsync();

            if (user == null)
            {
                return NotFound(new { message = "User not found" });
            }

            return Ok(user);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving user {UserId}", id);
            return StatusCode(500, new { message = "An error occurred while retrieving the user" });
        }
    }

    /// <summary>
    /// Validates input against malicious patterns
    /// Defense against XSS and SQL injection attempts
    /// </summary>
    private bool IsValidInput(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return false;

        var lowerInput = input.ToLower();

        // Check for SQL injection comment patterns (high confidence indicators)
        var sqlCommentPatterns = new[] { "--", "/*", "*/" };
        foreach (var pattern in sqlCommentPatterns)
        {
            if (lowerInput.Contains(pattern))
            {
                _logger.LogWarning("SQL comment pattern detected: {Pattern}", pattern);
                return false;
            }
        }

        // Check for SQL injection with quotes and keywords together
        if (lowerInput.Contains("'") && 
            (lowerInput.Contains(" or ") || lowerInput.Contains(" and ") || 
             lowerInput.Contains("drop ") || lowerInput.Contains("delete ") ||
             lowerInput.Contains("union ") || lowerInput.Contains("select ")))
        {
            _logger.LogWarning("SQL injection pattern detected with quotes and keywords");
            return false;
        }

        // Check for common XSS patterns
        var xssPatterns = new[]
        {
            "<script", "</script", "javascript:", "onerror=",
            "onload=", "onclick=", "<iframe", "</iframe",
            "eval(", "expression(", "vbscript:", "data:text/html"
        };

        foreach (var pattern in xssPatterns)
        {
            if (lowerInput.Contains(pattern))
            {
                _logger.LogWarning("XSS pattern detected: {Pattern}", pattern);
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Validates email format with additional security checks
    /// </summary>
    private bool IsValidEmail(string email)
    {
        if (string.IsNullOrWhiteSpace(email))
            return false;

        // Basic format check (already done by [EmailAddress] attribute, but double-checking)
        try
        {
            var addr = new System.Net.Mail.MailAddress(email);
            return addr.Address == email && IsValidInput(email);
        }
        catch
        {
            return false;
        }
    }
}
