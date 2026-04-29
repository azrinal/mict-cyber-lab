<?php
// Secure session configuration
session_set_cookie_params([
    'lifetime' => 0,
    'path' => '/',
    'domain' => '',
    'secure' => false, // Change to true if using HTTPS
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
    // 1. CSRF Token Validation
    if (!isset($_POST['csrf_token']) || $_POST['csrf_token'] !== $_SESSION['csrf_token']) {
        die("CSRF token validation failed. Unauthorized request.");
    }

    $firstname = $_POST['firstName'];
    $lastname = $_POST['lastName'];
    $username = $_POST['username'];
    $password = $_POST['password'];
    $confirmpassword = $_POST['confirmPassword'];
    $cnic = $_POST['cnic'];
    $dob = $_POST['dob'];
    $contact = $_POST['phone'];
    $gen = $_POST['gender'];
    $email = $_POST['email'];

    // 2. SQL Injection Protection: Prepared Statement for duplicate check
    $checkQuery = "SELECT aid FROM accounts WHERE username = ? OR cnic = ? OR phone = ? OR email = ?";
    $stmt = mysqli_prepare($con, $checkQuery);
    mysqli_stmt_bind_param($stmt, "ssss", $username, $cnic, $contact, $email);
    mysqli_stmt_execute($stmt);
    $result = mysqli_stmt_get_result($stmt);
    $row = mysqli_fetch_assoc($result);

    if (!empty($row['aid'])) {
        echo "<script> alert('Credentials already exist'); window.location.href = 'signup.php'; </script>";
        exit();
    }

    // Input Validations
    if ($password != $confirmpassword) {
        echo "<script> alert('Passwords do not match'); window.location.href = 'signup.php'; </script>";
        exit();
    }
    if (strlen($password) < 8) {
        echo "<script> alert('Password too short (min 8 chars)'); window.location.href = 'signup.php'; </script>";
        exit();
    }
    if (strtotime($dob) > time()) {
        echo "<script> alert('Invalid date of birth'); window.location.href = 'signup.php'; </script>";
        exit();
    }
    if ($gen == "S") {
        echo "<script> alert('Please select gender'); window.location.href = 'signup.php'; </script>";
        exit();
    }
    if (preg_match('/\D/', $cnic) || strlen($cnic) != 13) {
        echo "<script> alert('Invalid CNIC (must be 13 digits)'); window.location.href = 'signup.php'; </script>";
        exit();
    }
    if (preg_match('/\D/', $contact) || strlen($contact) != 11) {
        echo "<script> alert('Invalid phone number (must be 11 digits)'); window.location.href = 'signup.php'; </script>";
        exit();
    }

    // 3. Password Hashing
    $hashed_password = password_hash($password, PASSWORD_BCRYPT);

    // 4. SQL Injection Protection: Prepared Statement for insertion
    $insertQuery = "INSERT INTO `accounts` (afname, alname, phone, email, cnic, dob, username, gender, password) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)";
    $stmt = mysqli_prepare($con, $insertQuery);
    mysqli_stmt_bind_param($stmt, "sssssssss", $firstname, $lastname, $contact, $email, $cnic, $dob, $username, $gen, $hashed_password);
    $result = mysqli_stmt_execute($stmt);

    if ($result) {
        echo "<script> alert('Account successfully created'); window.location.href = 'login.php'; </script>";
    } else {
        echo "<script> alert('Error creating account'); </script>";
    }
}
?>

<!DOCTYPE html>
<html lang="en">

<head>
    <meta charset="UTF-8" />
    <meta http-equiv="X-UA-Compatible" content="IE=edge" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>ByteBazaar - Sign Up</title>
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
                <li><a href="login.php">login</a></li>
                <li><a class="active" href="signup.php">SignUp</a></li>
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
        <h3 style="color: darkred; margin: auto">Create Account</h3>
        <input class="input1" id="fn" name="firstName" type="text" placeholder="First Name *" required="required">
        <input class="input1" id="ln" name="lastName" type="text" placeholder="Last Name *" required="required">
        <input class="input1" id="user" name="username" type="text" placeholder="Username *" required="required">
        <input class="input1" id="email" name="email" type="email" placeholder="Email *" required="required">
        <input class="input1" id="pass" name="password" type="password" placeholder="Password *" required="required">
        <input class="input1" id="cpass" name="confirmPassword" type="password" placeholder="Confirm Password *" required="required">
        <input class="input1" id="cnic" name="cnic" type="text" placeholder="CNIC *" required="required">
        <input class="input1" id="dob" name="dob" type="date" placeholder="Date Of Birth" required="required">
        <input class="input1" id="contact" name="phone" type="text" placeholder="Contact Number *" required="required">
        <select class="select1" id="gen" name="gender" required="required">
            <option value="S">Select Gender</option>
            <option value="M">Male</option>
            <option value="F">Female</option>
        </select>
        <button name="submit" type="submit" class="btn">Submit</button>
    </form>

    <div class="sign">
        <a href="login.php" class="signn">Already have an account? Login here</a>
    </div>

    <footer class="section-p1">
        <div class="col">
            <img class="logo" src="img/logo.png" />
            <p><strong>Address: </strong> Street 2, Johar Town Block A, Lahore</p>
            <p><strong>Phone: </strong> +92324953752</p>
        </div>
        <div class="copyright">
            <p>2021. byteBazaar. Secured Version</p>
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