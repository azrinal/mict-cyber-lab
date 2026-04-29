<?php
/* Requirement 5: Secure Database Connection [cite: 946]
- Removed empty password for root (or dedicated user)
- Implemented error handling that prevents sensitive path disclosure
*/

// In a real lab environment, ensure 'root' has a password assigned in MySQL
$db_host = 'localhost';
$db_user = 'root';
$db_pass = 'YourSecurePassword123!'; // MUST match your MySQL root password
$db_name = 'project';

// Establish connection
$con = mysqli_connect($db_host, $db_user, $db_pass, $db_name);

if (!$con) {
    // Security Best Practice: Log the detailed error internally but show a generic message to the user
    error_log("Database connection failed: " . mysqli_connect_error());
    
    // Prevents "Application Error Disclosure" [cite: 372, 911]
    die("Connection failed. Please try again later.");
}

// Set charset to prevent encoding-based SQL injection bypasses
mysqli_set_charset($con, "utf8mb4");
?>