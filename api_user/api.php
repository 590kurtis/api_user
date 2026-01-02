<?php
// api.php
header("Access-Control-Allow-Origin: *");
header("Content-Type: application/json; charset=UTF-8");
// J'ai ajouté OPTIONS dans la liste des méthodes autorisées
header("Access-Control-Allow-Methods: GET,POST,PUT,DELETE,OPTIONS"); 
header("Access-Control-Allow-Headers: Content-Type, Access-Control-Allow-Headers, Authorization, X-Requested-With");

// --- MODIFICATION 1 : GESTION DU PREFLIGHT (CORS) ---
// Si le navigateur demande "Est-ce que je peux ?", on répond "Oui" tout de suite.
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(200);
    exit();
}

include_once 'db.php';

$method = $_SERVER['REQUEST_METHOD'];
$id = isset($_GET['id']) ? intval($_GET['id']) : null;
$action = isset($_GET['action']) ? $_GET['action'] : null;

$data = json_decode(file_get_contents("php://input"));

switch ($method) {
    case 'GET':
        // Lecture (Profils)
        if ($id) {
            $stmt = $conn->prepare("SELECT id, pseudo, email, nom, prenom, telephone, adresse FROM utilisateurs WHERE id = ?");
            $stmt->execute([$id]);
            $user = $stmt->fetch();
            if ($user) {
                echo json_encode($user);
            } else {
                http_response_code(404);
                echo json_encode(["message" => "Utilisateur introuvable."]);
            }
        } else {
            $stmt = $conn->query("SELECT id, pseudo, email, nom, prenom, telephone, adresse FROM utilisateurs");
            $users = $stmt->fetchAll();
            echo json_encode($users);
        }
        break;

    case 'POST':
        // --- SCÉNARIO 1 : CONNEXION (LOGIN) ---
        if ($action === 'login') {
            if (!empty($data->email) && !empty($data->password)) {
                $stmt = $conn->prepare("SELECT * FROM utilisateurs WHERE email = ?");
                $stmt->execute([$data->email]);
                $user = $stmt->fetch();

                if ($user && password_verify($data->password, $user['password'])) {
                    unset($user['password']); 

                    // --- MODIFICATION 2 : AJOUT DE success: true ---
                    echo json_encode([
                        "success" => true,
                        "message" => "Connexion réussie.",
                        "user" => $user
                    ]);
                } else {
                    http_response_code(401);
                    // --- MODIFICATION 3 : AJOUT DE success: false ---
                    echo json_encode([
                        "success" => false,
                        "message" => "Email ou mot de passe incorrect."
                    ]);
                }
            } else {
                http_response_code(400);
                echo json_encode([
                    "success" => false,
                    "message" => "Email et mot de passe requis."
                ]);
            }
        }
        
        // --- SCÉNARIO 2 : INSCRIPTION (REGISTER) ---
        else {
            if (!empty($data->pseudo) && !empty($data->email) && !empty($data->password)) {
                
                $check = $conn->prepare("SELECT id FROM utilisateurs WHERE email = ?");
                $check->execute([$data->email]);
                
                if ($check->rowCount() > 0) {
                    http_response_code(409);
                    echo json_encode([
                        "success" => false,
                        "message" => "Cet email est déjà utilisé."
                    ]);
                } else {
                    $sql = "INSERT INTO utilisateurs (pseudo, email, password, nom, prenom, telephone, adresse) VALUES (?, ?, ?, ?, ?, ?, ?)";
                    $stmt = $conn->prepare($sql);
                    $hash = password_hash($data->password, PASSWORD_DEFAULT);

                    try {
                        $stmt->execute([
                            $data->pseudo, $data->email, $hash, 
                            $data->nom ?? '', $data->prenom ?? '', 
                            $data->telephone ?? '', $data->adresse ?? ''
                        ]);
                        http_response_code(201);
                        echo json_encode([
                            "success" => true,
                            "message" => "Inscription réussie.", 
                            "id" => $conn->lastInsertId()
                        ]);
                    } catch (Exception $e) {
                        http_response_code(503);
                        echo json_encode([
                            "success" => false,
                            "message" => "Erreur technique lors de l'inscription."
                        ]);
                    }
                }
            } else {
                http_response_code(400);
                echo json_encode([
                    "success" => false,
                    "message" => "Données incomplètes."
                ]);
            }
        }
        break;

    case 'PUT':
        // Mise à jour profil
        if ($id && !empty($data)) {
            $stmt = $conn->prepare("SELECT * FROM utilisateurs WHERE id = ?");
            $stmt->execute([$id]);
            $currentUser = $stmt->fetch();

            if (!$currentUser) {
                http_response_code(404); 
                echo json_encode(["success" => false, "message" => "Introuvable"]); 
                break;
            }

            $pseudo = $data->pseudo ?? $currentUser['pseudo'];
            $email = $data->email ?? $currentUser['email'];
            $nom = $data->nom ?? $currentUser['nom'];
            $prenom = $data->prenom ?? $currentUser['prenom'];
            $telephone = $data->telephone ?? $currentUser['telephone'];
            $adresse = $data->adresse ?? $currentUser['adresse'];

            $sql = "UPDATE utilisateurs SET pseudo=?, email=?, nom=?, prenom=?, telephone=?, adresse=? WHERE id=?";
            $stmt = $conn->prepare($sql);
            $stmt->execute([$pseudo, $email, $nom, $prenom, $telephone, $adresse, $id]);
            
            echo json_encode([
                "success" => true,
                "message" => "Profil mis à jour."
            ]);
        }
        break;

    case 'DELETE':
        if ($id) {
            $stmt = $conn->prepare("DELETE FROM utilisateurs WHERE id = ?");
            $stmt->execute([$id]);
            echo json_encode([
                "success" => true,
                "message" => "Utilisateur supprimé."
            ]);
        }
        break;
}
?>