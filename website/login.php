<?php
// 1. Secure session configuration
session_set_cookie_params([
    'lifetime' => 0,
    'path' => '/',
    'domain' => '',
    'secure' => false, // Set to true if using HTTPS
    'httponly' => true, // Prevents JavaScript access to mitigate session hijacking
    'samesite' => 'Strict'
]);

session_start();

include("include/connect.php");

// Initialize CSRF token if it doesn't exist
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

if (isset($_POST['submit'])) {
    // 2. CSRF Token Validation
    if (!isset($_POST['csrf_token']) || $_POST['csrf_token'] !== $_SESSION['csrf_token']) {
        die("CSRF token validation failed.");
    }

    $username = $_POST['username'];
    $password = $_POST['password'];

    // 3. SQL Injection Protection: Prepared Statement
    // We only select by username to then verify the hashed password in PHP
    $query = "SELECT aid, password FROM accounts WHERE username=?";
    $stmt = mysqli_prepare($con, $query);
    mysqli_stmt_bind_param($stmt, "s", $username);
    mysqli_stmt_execute($stmt);
    $result = mysqli_stmt_get_result($stmt);

    if ($row = mysqli_fetch_assoc($result)) {
        // 4. Password Hashing Verification
        if (password_verify($password, $row['password'])) {
            
            // 5. Prevent Session Hijacking: Regenerate ID on login
            session_regenerate_id(true);

            $_SESSION['aid'] = $row['aid'];
            header("Location: profile.php");
            exit();
        } else {
            echo "<script> alert('Invalid username or password') </script>";
        }
    } else {
         echo "<script> alert('Invalid username or password') </script>";
    }
}
?>

<!DOCTYPE html>
<html lang="en">

<head>
    <meta charset="UTF-8" />
    <meta http-equiv="X-UA-Compatible" content="IE=edge" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>ByteBazaar - Login</title>
    <link rel="stylesheet" href="https://pro.fontawesome.com/releases/v5.10.0/css/all.css" />
    <link rel="stylesheet" href="style.css" />
</head>

<body>
    <section id="header">
        <a href="index.php"><img src="img/logo.png" class="logo" alt="Logo" /></a>
        <div>
            <ul id="navbar">
                <li><a href="index.php">Home</a></li>
                <li><a href="shop.php">Shop</a></li>
                <li><a href="about.php">About</a></li>
                <li><a href="contact.php">Contact</a></li>
                <li><a class="active" href="login.php">login</a></li>
                <li><a href="signup.php">SignUp</a></li>
                <li><a href="admin.php">Admin</a></li>
                <li id="lg-bag">
                    <a href="cart.php"><i class="far fa-shopping-bag"></i></a>
                </li>
                <a href="#" id="close"><i class="far fa-times"></i></a>
            </ul>
        </div>
    </section>

    <form method="post" id="form">
        <input type="hidden" name="csrf_token" value="<?php echo $_SESSION['csrf_token']; ?>">
        <h3 style="color: darkred; margin: auto">Login to Your Account</h3>
        <input class="input1" id="user" name="username" type="text" placeholder="Username *" required>
        <input class="input1" id="pass" name="password" type="password" placeholder="Password *" required>
        <button type="submit" class="btn" name="submit">login</button>
    </form>

    <div class="sign">
        <a href="signup.php" class="signn">Do not have an account? Sign Up</a>
    </div>

    <footer class="section-p1">
        <div class="copyright">
            <p>2021. byteBazaar. Secured Login System</p>
        </div>
    </footer>
</body>
</html>

<script>
window.addEventListener("unload", function() {
  // Call a PHP script to log out the user
  var xhr = new XMLHttpRequest();
  xhr.open("GET", "logout.php", false);
  xhr.send();
});
</script>