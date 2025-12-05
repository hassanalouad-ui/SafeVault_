-- SafeVault Database Schema
-- This schema defines the Users table with proper constraints

-- Create Users table with security considerations
CREATE TABLE Users (
    UserID INT PRIMARY KEY AUTO_INCREMENT,
    Username VARCHAR(100) NOT NULL UNIQUE,
    Email VARCHAR(100) NOT NULL UNIQUE,
    CreatedAt DATETIME DEFAULT CURRENT_TIMESTAMP,
    UpdatedAt DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    
    -- Constraints for data integrity
    CONSTRAINT chk_username_length CHECK (CHAR_LENGTH(Username) >= 3),
    CONSTRAINT chk_email_format CHECK (Email LIKE '%_@__%.__%')
);

-- Create index for faster lookups
CREATE INDEX idx_username ON Users(Username);
CREATE INDEX idx_email ON Users(Email);

-- Sample secure query examples (for reference - use parameterized queries in code)
-- CORRECT: Use parameterized queries in your application code
-- WRONG: SELECT * FROM Users WHERE Username = 'input'; -- This is vulnerable to SQL injection
-- RIGHT: SELECT * FROM Users WHERE Username = @username; -- Use parameters/prepared statements
