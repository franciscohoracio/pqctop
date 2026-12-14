# Firma de código en Windows con SignPath

El `.exe` de Windows se firma con Authenticode a través de [SignPath.io](https://about.signpath.io), con un certificado gratuito de [SignPath Foundation](https://signpath.org) para proyectos de código abierto. Sin firma, Smart App Control (Windows 11) bloquea el ejecutable sin ofrecer ninguna excepción.

El workflow `.github/workflows/release.yml` ya está preparado, pero **la firma solo se activa cuando existe la variable de repositorio `SIGNPATH_ORGANIZATION_ID`**. Hasta entonces, las releases siguen saliendo sin firmar, igual que antes.

## Qué hace el workflow

En el job de Windows:

1. Incrusta en el `.exe` la información de versión de Windows (`ProductName` = `pqc-monitor`, `ProductVersion` = versión del tag sin la `v`), el icono y un manifiesto GUI, usando `go-winres`. Comprueba que `ProductName` y `ProductVersion` quedaron bien antes de seguir.
2. Si `SIGNPATH_ORGANIZATION_ID` está definida:
   1. sube el `.exe` sin firmar como artefacto temporal (`signpath-unsigned-windows-amd64` y `signpath-unsigned-windows-arm64`, se borran al día siguiente); cada arquitectura genera su propia petición de firma, así que cada release necesita dos aprobaciones;
   2. envía la petición de firma con `signpath/github-action-submit-signing-request@v3`, pasando la versión como parámetro `version`, y espera hasta 5 horas a que un aprobador la apruebe en SignPath;
   3. reemplaza el `.exe` por el firmado y comprueba con `Get-AuthenticodeSignature` que la firma es válida; si no lo es, la release falla y no se publica.
3. Empaqueta el `.zip` de la release. El job de publicación solo descarga los artefactos `asset-*`, así que el `.exe` sin firmar nunca llega a la release.

## Alta en SignPath Foundation (una sola vez)

1. **Solicitar el programa** en <https://signpath.org/apply>. Requisitos principales:
   - licencia aprobada por la OSI sin licencias comerciales duales (el proyecto es Apache-2.0);
   - sin código propietario, mantenido activamente y con la funcionalidad documentada en la página de descarga;
   - **MFA** para todos los miembros, tanto en SignPath como en GitHub;
   - una sección **«Code signing policy»** en la página principal del proyecto (ya está en el README, en «Política de firma de código»).
2. Cuando aprueben el proyecto, en SignPath:
   1. **Trusted Build System:** añadir el predefinido *GitHub.com* a la organización y enlazarlo al proyecto.
   2. **Proyecto:** slug `pqc-monitor` (o el que elijas; ver variables abajo).
   3. **Artifact configuration:** pegar como configuración por defecto el contenido de [`.signpath/artifact-configuration.xml`](../.signpath/artifact-configuration.xml). Restringe la firma a `pqc-monitor.exe` con `product-name="pqc-monitor"` y `product-version` igual a la versión enviada por el workflow, como exige la Fundación.
   4. **Signing policy:** la de release (`release-signing` por defecto). La Fundación exige aprobación manual para cada release.
   5. **API token:** crear un usuario CI con permiso de *submitter* en esa política y generar su token.
3. En GitHub, **Settings → Secrets and variables → Actions**:

   | Tipo | Nombre | Valor |
   | :--- | :--- | :--- |
   | Secret | `SIGNPATH_API_TOKEN` | Token del usuario CI de SignPath. |
   | Variable | `SIGNPATH_ORGANIZATION_ID` | ID de la organización en SignPath. Activa la firma. |
   | Variable (opcional) | `SIGNPATH_PROJECT_SLUG` | Slug del proyecto si no es `pqc-monitor`. |
   | Variable (opcional) | `SIGNPATH_SIGNING_POLICY_SLUG` | Slug de la política si no es `release-signing`. |

4. Publicar un tag nuevo (`vX.Y.Z`). El job de Windows quedará esperando a que un aprobador apruebe la petición en SignPath; el enlace aparece en el log del paso «Sign Windows binary with SignPath».

## Probar sin publicar una release

En **Actions → Release → Run workflow** puedes lanzar el workflow a mano: compila y empaqueta todas las plataformas con la versión que indiques, pero no publica ninguna release. Los paquetes quedan como artefactos de la ejecución (`asset-windows-amd64`, etc.). Marca **sign** para enviar también el `.exe` a SignPath (por ejemplo, con una política de firma de prueba en `SIGNPATH_SIGNING_POLICY_SLUG`).

## Comprobar un `.exe` firmado

```powershell
Get-AuthenticodeSignature .\pqc-monitor.exe | Format-List Status, SignerCertificate
(Get-Item .\pqc-monitor.exe).VersionInfo | Format-List ProductName, ProductVersion
```

`Status` debe ser `Valid` y el editor del certificado, **SignPath Foundation**.

## Limitaciones

- La firma no da reputación inmediata ante SmartScreen: las primeras descargas de una versión nueva todavía pueden mostrar «Windows protegió su PC» hasta que el certificado acumule reputación.
- Si nadie aprueba la petición en 5 horas, el job de Windows falla y la release no se publica; basta con volver a ejecutar el workflow.
