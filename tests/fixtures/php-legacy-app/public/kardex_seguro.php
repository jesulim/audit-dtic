<?php
// Fixture de control seguro (no debe generar falsos positivos)
session_start();

if (!isset($_SESSION['usuario_id'], $_SESSION['rol'])) {
    http_response_code(401);
    exit('No autenticado');
}

$idSolicitado = filter_input(INPUT_GET, 'id_estudiante', FILTER_VALIDATE_INT);
if ($idSolicitado === false || $idSolicitado <= 0) {
    http_response_code(400);
    exit('Identificador invalido');
}

if ($_SESSION['rol'] !== 'admin' && (int) $_SESSION['usuario_id'] !== $idSolicitado) {
    http_response_code(403);
    exit('Acceso denegado');
}

$stmt = $pdo->prepare('SELECT id, materia, nota FROM kardex WHERE id_estudiante = :id');
$stmt->execute([':id' => $idSolicitado]);
$registros = $stmt->fetchAll(PDO::FETCH_ASSOC);
