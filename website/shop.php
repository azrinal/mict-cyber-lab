<?php
// Secure session configuration [cite: 56, 81]
session_set_cookie_params([
    'lifetime' => 0,
    'path' => '/',
    'domain' => '',
    'secure' => false, // Set to true if using HTTPS [cite: 90]
    'httponly' => true, // Prevents JavaScript access to mitigate hijacking [cite: 84]
    'samesite' => 'Strict'
]);

session_start();

// Initialize CSRF token if it doesn't exist [cite: 82]
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8" />
    <meta http-equiv="X-UA-Compatible" content="IE=edge" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>ByteBazaar - Shop</title>
    <link rel="stylesheet" href="https://pro.fontawesome.com/releases/v5.10.0/css/all.css" />
    <link rel="stylesheet" href="style.css" />
    <style>
    .search-container { display: flex; align-items: center; justify-content: flex-end; background: #e3e6f3; padding: 10px; }
    #category-filter, #search { padding: 6px; margin-right: 10px; border: none; border-radius: 4px; }
    #search-btn { outline: none; border: none; padding: 10px 30px; background-color: navy; color: white; border-radius: 1rem; cursor: pointer; }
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

    <section id="page-header">
        <h2>Premium Gaming</h2>
        <p>Save more with coupons & up to 70% off!</p>
    </section>

    <div class="search-container">
        <form id="search-form" method="post">
            <input type="hidden" name="csrf_token" value="<?php echo $_SESSION['csrf_token']; ?>">
            <label for="search">Search:</label>
            <input type="text" id="search" name="search">
            <label for="category-filter">Category:</label>
            <select id="category-filter" name="cat">
                <option value="all">All</option>
                <option value="keyboard">Keyboard</option>
                <option value="motherboard">Motherboard</option>
                <option value="mouse">Mouse</option>
                <option value="cpu">CPU</option>
                <option value="gpu">GPU</option>
                <option value="ram">RAM</option>
            </select>
            <button type="submit" id="search-btn" name="search1">Search</button>
        </form>
    </div>

    <?php
    include("include/connect.php");
    if (isset($_POST['search1'])) {
        // Requirement 1: CSRF Validation [cite: 82]
        if (!isset($_POST['csrf_token']) || $_POST['csrf_token'] !== $_SESSION['csrf_token']) {
            die("CSRF token validation failed. Unauthorized request.");
        }

        // Requirement 6: Input Validation 
        $search_raw = $_POST['search'];
        $cat_raw = $_POST['cat'];

        if (strlen($search_raw) > 50) die("Search term is too long.");
        if (!empty($search_raw) && !preg_match("/^[a-zA-Z0-9 ]*$/", $search_raw)) die("Invalid characters in search term.");
        
        $allowed_cats = ['all', 'keyboard', 'motherboard', 'mouse', 'cpu', 'gpu', 'ram'];
        if (!in_array($cat_raw, $allowed_cats)) die("Invalid category.");

        // Requirement 2: SQL Injection Protection (Prepared Statements) [cite: 83]
        $searchTerm = "%" . $search_raw . "%"; 
        if ($cat_raw == "all") {
            $sql = "SELECT * FROM products WHERE (pname LIKE ? OR brand LIKE ? OR description LIKE ?)";
            $stmt = mysqli_prepare($con, $sql);
            mysqli_stmt_bind_param($stmt, "sss", $searchTerm, $searchTerm, $searchTerm);
        } else {
            $sql = "SELECT * FROM products WHERE (pname LIKE ? OR brand LIKE ? OR description LIKE ?) AND category = ?";
            $stmt = mysqli_prepare($con, $sql);
            mysqli_stmt_bind_param($stmt, "ssss", $searchTerm, $searchTerm, $searchTerm, $cat_raw);
        }

        mysqli_stmt_execute($stmt);
        $result = mysqli_stmt_get_result($stmt);

        if ($result) {
            echo "<section id='product1' class='section-p1'><div class='pro-container'>";
            while ($row = mysqli_fetch_assoc($result)) {
                $pid = $row['pid'];
                $pname = (strlen($row['pname']) > 35) ? substr($row['pname'], 0, 35) . '...' : $row['pname'];
                
                // Requirement 7: XSS Mitigation [cite: 88]
                $pname_esc = htmlspecialchars($pname);
                $brand_esc = htmlspecialchars($row['brand']);
                $img_esc = htmlspecialchars($row['img']);
                $price_esc = htmlspecialchars($row['price']);

                echo "
                    <div class='pro' onclick='topage($pid)'>
                      <img src='product_images/$img_esc' height='235px' width='235px' alt='' />
                      <div class='des'>
                        <span>$brand_esc</span>
                        <h5>$pname_esc</h5>
                        <h4>$$price_esc</h4>
                      </div>
                      <a onclick='topage($pid)'><i class='fal fa-shopping-cart cart'></i></a>
                    </div>";
            }
            echo "</div></section>";
        }
    } else {
        // Default random product display
        $select = "SELECT * FROM products WHERE qtyavail > 0 ORDER BY RAND()";
        $result = mysqli_query($con, $select);
        if ($result) {
            echo "<section id='product1' class='section-p1'><div class='pro-container'>";
            while ($row = mysqli_fetch_assoc($result)) {
                $pid = $row['pid'];
                echo "<div class='pro' onclick='topage($pid)'>
                        <img src='product_images/".htmlspecialchars($row['img'])."' height='235px' width='235px' />
                        <div class='des'>
                            <h5>".htmlspecialchars($row['pname'])."</h5>
                            <h4>$".htmlspecialchars($row['price'])."</h4>
                        </div>
                      </div>";
            }
            echo "</div></section>";
        }
    }
    ?>

    <footer class="section-p1">
        <div class="copyright"><p>2021. byteBazaar. Secured Version</p></div>
    </footer>
    <script src="script.js"></script>
</body>
</html>

<script>
    function topage(pid) { window.location.href = `sproduct.php?pid=${pid}`; }
    window.addEventListener("unload", function() {
        var xhr = new XMLHttpRequest();
        xhr.open("GET", "logout.php", false);
        xhr.send();
    });
</script>