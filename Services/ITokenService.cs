using System.Security.Claims;

namespace SafeVault.Services;

/// <summary>
/// Interface for JWT token operations
/// </summary>
public interface ITokenService
{
    /// <summary>
    /// Generates a JWT token for a user
    /// </summary>
    string GenerateToken(int userId, string username, string role);

    /// <summary>
    /// Validates a JWT token and returns claims
    /// </summary>
    ClaimsPrincipal? ValidateToken(string token);
}
