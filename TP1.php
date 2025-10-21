<?php

try{
        $pdo = new PDO("pgsql:host=db;port=5432;dbname=devdb", 'devuser', 'devpass');
    }catch (PDOException $e) {
        echo "Erreur de la connexion à la base de données : ".$e->getMessage();
    }

if($_SERVER['REQUEST_METHOD'] === 'POST'){

    $errors = [];
    $refreshData = [];

    $firstname = isset($_POST['firstname']) ? trim($_POST['firstname']) : '';
    $lastname = isset($_POST['lastname']) ? strtoupper(trim($_POST['lastname'])) : '';
    $email = isset($_POST['email']) ? strtolower(trim($_POST['email'])) : '';
    $pwd = isset($_POST['pwd']) ? $_POST['pwd'] : '';
    $pwdConfirm = isset($_POST['pwdConfirm']) ? $_POST['pwdConfirm'] : '';

    $firstname = preg_replace('/\s+/', ' ', $firstname);
    $lastname = preg_replace('/\s+/', ' ', $lastname);

    $refreshData['firstname'] = $firstname;
    $refreshData['lastname'] = $lastname;
    $refreshData['email'] = $email;

    $namePattern = '/^[\p{L}\- ]+$/u';
    $pwdPattern = '/^(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/';

    if ($firstname !== '' && !preg_match($namePattern, $firstname)) {
        $errors[] = "Prénom invalide : seuls les lettres, espaces et '-' sont autorisés.";
    }

    if ($lastname !== '' && !preg_match($namePattern, $lastname)) {
        $errors[] = "Nom invalide : seuls les lettres, espaces et '-' sont autorisés.";
    }

    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $errors[] = "Email invalide.";
    }

    if (!preg_match($pwdPattern, $pwd)) {
        $errors[] = "Le mot de passe doit comporter au moins 8 caractères, dont au moins un chiffre et un caractère spécial.";
    }

    if ($pwd !== $pwdConfirm) {
        $errors[] = "Les mots de passe ne correspondent pas.";
    }

    $query = $pdo->prepare("SELECT COUNT(*) FROM public.\"user\" WHERE email = :email");
    $query->execute(['email' => $email]);
    if ($query->fetchColumn() > 0) {
        $errors[] = "Cet email est déjà utilisé.";
    }

    if (empty($errors)) {
        $hashedPwd = password_hash($pwd, PASSWORD_BCRYPT);
        $query = $pdo->prepare("INSERT INTO public.\"user\" (firstname, lastname, email, pwd) VALUES (:firstname, :lastname, :email, :pwd)");
        $query->execute([
            'firstname' => $firstname,
            'lastname' => $lastname,
            'email' => $email,
            'pwd' => $hashedPwd
        ]);
        echo "Inscription réussie!";
    } else {
        foreach ($errors as $error) {
            echo "<p style='color:red;'>$error</p>";
        }
    }
}


?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Document</title>
</head>
<body>
    <form method="post">
            <label for="lastname">Nom</label>
            <input id="lastname" type="text" name="lastname"value="<?php echo !empty($errors) ? htmlspecialchars($refreshData['lastname'] ?? '', ENT_QUOTES) : ''; ?>"/>
            
            <label for="firstname">Prénom</label>
            <input id="firstname" type="text" name="firstname"value="<?php echo !empty($errors) ? htmlspecialchars($refreshData['firstname'] ?? '', ENT_QUOTES) : ''; ?>"/>
            
            <label for="email">Email</label>
            <input id="email" type="email" name="email"value="<?php echo !empty($errors) ? htmlspecialchars($refreshData['email'] ?? '', ENT_QUOTES) : ''; ?>"/>
            
            <label for="pwd">Mot de passe</label>
            <input id="pwd" type="password" name="pwd"/>
            
            <label for="pwdConfirm">Confirmer le mot de passe</label>
            <input id="pwdConfirm" type="password" name="pwdConfirm"/>
            
            <button type="submit">S'inscrire</button>
    </form>
</body>
</html>