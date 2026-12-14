# Referencia PHP / Yii2 + Microsoft SQL Server (Documentación Forense e Incidente)

Patrones específicos basados en `gitlab.usfx.bo/mendoza.jose/code-skills.git` para correlacionar incidentes en aplicaciones **PHP 8.x / Yii2** con **SQL Server**.

## 1. Inyección SQL (`createCommand`, `findBySql`, `Query::where`)
- Buscar concatenación o interpolación directa en:
  - `Yii::$app->db->createCommand("SELECT ... " . $var)` sin `->bindValue(':param', $var)` ni arreglo de parámetros `createCommand($sql, [':param' => $var])`.
  - `findBySql(...)` o `->where("campo = '$var'")` en lugar de `->where(['campo' => $var])` o `->andWhere('campo = :v', [':v' => $var])`.
- En logs de SQL Server, prestar atención a `SQLSTATE`, `UNION SELECT`, `WAITFOR DELAY` y `xp_cmdshell`.

## 2. Control de Acceso, Autenticación y Métodos HTTP (`behaviors()`)
- Revisar `behaviors()` en controladores de `controllers/`, `modules/` y `api/`:
  - Confirmar que `authenticator` (ej. `HttpBearerAuth`) y `AccessControl` estén activos y no comentados.
  - Alertar si acciones sensibles o de escritura permiten usuarios anónimos (`'roles' => ['?']`) o carecen de `AccessControl`.
  - Verificar que `VerbFilter` restrinja acciones de escritura (pagos, registros, borrados) a `['POST']`, `['PUT']` o `['DELETE']`, prohibiendo `GET`.
  - Confirmar que `$this->enableCsrfValidation` no esté en `false` en controladores web.

## 3. Subida de Archivos (`UploadedFile`) e IDOR
- Verificar en usos de `UploadedFile` y `saveAs()`:
  - Lista blanca estricta de extensiones (`jpg`, `jpeg`, `png`, `pdf`).
  - Tipo MIME real con `FileHelper::getMimeType($file->tempName)`.
  - Límite de tamaño (`$file->size`) y almacenamiento seguro.
- Confirmar validación de pertenencia (`Yii::$app->user->id`) antes de leer, descargar o modificar registros por ID (`$idPostulacion`, `$idPersona`, `$id`).

## 4. Asignación Masiva y Validación de Modelos (`ActiveRecord`)
- Revisar `$model->load(Yii::$app->request->post())` seguido de `$model->save(false)`.
- Revisar `rules()` y `scenarios()` para asegurar que campos críticos (`IdPersona`, `Password`, `Rol`, `Verificado`, `CodigoEstado`, `Monto`) no queden marcados como `safe` en formularios públicos o de perfil.

## 5. Estabilidad PHP 8.x y Errores 500 Provocados
- Identificar accesos directos a índices sobre resultados de `queryOne()` o `findOne()` sin comprobar `if (!$resultado)` antes de leer `$resultado['campo']` (genera errores fatales en PHP 8.1+ explotables como ruido/DoS en logs).
- Verificar transacciones (`beginTransaction()`, `commit()`, `rollBack()`) activas en operaciones críticas con múltiples escrituras.

## 6. Depuración, Secretos y Archivos Residuales
- Confirmar en `web/index.php` y `api/web/index.php` que `YII_DEBUG` sea `false` y `YII_ENV` sea `'prod'`.
- Revisar archivos olvidados (`*back.php`, `*test.php`, `pruebas.php`, copias de controladores dentro de `views/`) y posibles *webshells* en `web/` o `runtime/`.
- Revisar `config/` y `params.php` buscando credenciales en texto plano no ignoradas en `.gitignore` (**nunca imprimir el valor real del secreto**).
