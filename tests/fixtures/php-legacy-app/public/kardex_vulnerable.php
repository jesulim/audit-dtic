<?php
// Fixture defensivo intencionalmente vulnerable para pruebas estaticas
require_once __DIR__ . '/../config/db.php';

// 1. URL expuesta + IDOR: falta session_start() / verificacion de sesion y rol
$idEstudiante = $_GET['id_estudiante'] ?? '';

// 2. SQL Injection: concatenacion directa en mysqli_query
$sql = "SELECT id, materia, nota FROM kardex WHERE id_estudiante = '" . $idEstudiante . "'";
$resultado = mysqli_query($conn, $sql);

// 3. Validacion de entrada: subida de archivo sin allowlist, MIME ni limite de tamano
if (isset($_FILES['doc'])) {
    $destino = __DIR__ . '/uploads/' . $_FILES['doc']['name'];
    move_uploaded_file($_FILES['doc']['tmp_name'], $destino);
}
