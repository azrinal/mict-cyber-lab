<?php
// Secure session configuration [cite: 944]
session_set_cookie_params([
    'lifetime' => 0,
    'path' => '/',
    'httponly' => true,
    'samesite' => 'Strict'
]);
session_start();
include("include/connect.php");

// Requirement 8: Prevention of IDOR - Validate pid is a numeric integer 
$pid = isset($_GET['pid']) ? (int)$_GET['pid'] : 0;

if ($pid <= 0) {
    header("Location: shop.php");
    exit();
}

// Requirement 2: SQL Injection Protection for Product Details 
$query = "SELECT * FROM products WHERE pid = ?";
$stmt = mysqli_prepare($con, $query);
mysqli_stmt_bind_param($stmt, "i", $pid);
mysqli_stmt_execute($stmt);
$result = mysqli_stmt_get_result($stmt);
$product = mysqli_fetch_assoc($result);

if (!$product) {
    die("Product not found.");
}

// Extract variables for easier use
$pname = $product['pname'];
$desc = $product['description'];
$qty = $product['qtyavail'];
$price = $product['price'];
$cat = $product['category'];
$img = $product['img'];
$brand = $product['brand'];

// Check wishlist status securely 
$aid = $_SESSION['aid'];
$wishQuery = "SELECT * FROM wishlist WHERE aid = ? AND pid = ?";
$wStmt = mysqli_prepare($con, $wishQuery);
mysqli_stmt_bind_param($wStmt, "ii", $aid, $pid);
mysqli_stmt_execute($wStmt);
$wishResult = mysqli_stmt_get_result($wStmt);
$wishRow = mysqli_fetch_assoc($wishResult);
?>

<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta http-equiv="X-UA-Compatible" content="IE=edge" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>ByteBazaar - <?php echo htmlspecialchars($pname); ?></title>
  <link rel="stylesheet" href="https://pro.fontawesome.com/releases/v5.10.0/css/all.css" />
  <link rel="stylesheet" href="style.css" />
  <style>
    .heart { margin-left: 25px; display: inline-flex; justify-content: center; align-items: center; }
    .star i { font-size: 12px; color: rgb(243, 181, 25); }
    .tb { max-height: 400px; overflow-x: auto; overflow-y: auto; }
    .tb tr { height: 60px; margin: 10px; }
    .tb td { text-align: center; margin: 10px; padding-left: 40px; padding-right: 40px; }
    .rev { margin: 70px; }
  </style>
</head>

<body>
  <section id="header">
    <a href="index.php"><img src="img/logo.png" class="logo" alt="" /></a>
    <div>
      <ul id="navbar">
        <li><a href="index.php">Home</a></li>
        <li><a class="active" href="shop.php">Shop</a></li>
        <li><a href="about.php">About</a></li>
        <li><a href="contact.php">Contact</a></li>
        <?php
        if ($_SESSION['aid'] < 0) {
          echo "<li><a href='login.php'>login</a></li><li><a href='signup.php'>SignUp</a></li>";
        } else {
          echo "<li><a href='profile.php'>profile</a></li>";
        }
        ?>
        <li><a href="admin.php">Admin</a></li>
        <li id="lg-bag"><a href="cart.php"><i class="far fa-shopping-bag"></i></a></li>
        <a href="#" id="close"><i class="far fa-times"></i></a>
      </ul>
    </div>
  </section>

  <section id='prodetails' class='section-p1'>
    <div class='single-pro-image'>
      <img src='product_images/<?php echo htmlspecialchars($img); ?>' width='100%' id='MainImg' alt=' ' />
    </div>
    <div class='single-pro-details'>
      <h2><?php echo htmlspecialchars($pname); ?></h2>
      <h4><?php echo htmlspecialchars($cat) . " - " . htmlspecialchars($brand); ?></h4>
      <h4>$<?php echo htmlspecialchars($price); ?></h4>
      <form method='post'>
        <input type='number' name='qty' value='1' min='1' max='<?php echo (int)$qty; ?>'/>
        <button class='normal' name='submit'>Add to Cart</button>
        <?php
        if ($wishRow)
          echo "<a class='heart' href='sproduct.php?nw=$pid'><img src='img/full.png' style='margin: auto;' width='40px' height='40px' alt='' /></a>";
        else
          echo "<a class='heart' href='sproduct.php?w=$pid'><img src='img/empty.png' style='margin: auto;' width='40px' height='40px' alt='' /></a>";
        ?>
      </form>
      <h4>Product Details</h4>
      <span><?php echo htmlspecialchars($desc); ?></span>
    </div>
  </section>

  <?php
  [cite_start]// Requirement 2: SQLi Protection for Reviews [cite: 943]
  $revQuery = "SELECT accounts.username, reviews.rtext, reviews.rating FROM reviews 
               JOIN orders ON reviews.oid = orders.oid 
               JOIN accounts ON orders.aid = accounts.aid 
               WHERE reviews.pid = ?";
  $rStmt = mysqli_prepare($con, $revQuery);
  mysqli_stmt_bind_param($rStmt, "i", $pid);
  mysqli_stmt_execute($rStmt);
  $revResult = mysqli_stmt_get_result($rStmt);

  if (mysqli_num_rows($revResult) > 0) {
    echo "
    <div class='rev'>
      <h2>Reviews</h2>
      <div class='tb'>
        <table>
          <thead><tr><th>username</th><th style='min-width: 100px;'>rating</th><th>text</th></tr></thead>
          <tbody>";
    while ($r = mysqli_fetch_assoc($revResult)) {
      $stars = (int)$r['rating'];
      $empty = 5 - $stars;
      echo "<tr>
              <td>" . htmlspecialchars($r['username']) . "</td>
              <td style='min-width: 200px;'><div class='star'>";
      for ($i = 1; $i <= $stars; $i++) echo "<i class='fas fa-star'></i>";
      for ($i = 1; $i <= $empty; $i++) echo "<i class='far fa-star'></i>";
      echo "</div></td>
              <td><span>" . htmlspecialchars($r['rtext']) . "</span></td>
            </tr>";
    }
    echo "</tbody></table></div></div>";
  }
  ?>

  <footer class="section-p1">
    <div class="copyright">
      <p>2021. byteBazaar. Secured Version</p>
    </div>
  </footer>

  <script src="script.js"></script>
</body>
</html>

<script>
    window.addEventListener("unload", function () {
      var xhr = new XMLHttpRequest();
      xhr.open("GET", "logout.php", false);
      xhr.send();
    });
</script>