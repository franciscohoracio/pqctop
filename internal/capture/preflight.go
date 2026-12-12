package capture

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"pqc-monitor/internal/model"
)

const linuxCapNetRawBit = 13

// CheckPreflight runs a read-only OS capture readiness check for the current host
// without requesting elevation or leaving any capture devices open.
func CheckPreflight() model.CapturePreflight {
	return checkPreflight()
}

func eligibleInterfaceNames() []string {
	ifaces, _ := EligibleInterfaces()
	if len(ifaces) == 0 {
		return nil
	}
	names := make([]string, 0, len(ifaces))
	for _, iface := range ifaces {
		if iface.Name != "" {
			names = append(names, iface.Name)
		}
	}
	sort.Strings(names)
	return names
}

// shellQuotePOSIX quotes a path for POSIX shells only when needed.
func shellQuotePOSIX(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '/' || c == '.' || c == '_' || c == '-' || c == ':' || c == '+' || c == '@') {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// parseLinuxCapEff extracts the hexadecimal CapEff bitmask from /proc/self/status content.
func parseLinuxCapEff(procStatus string) (uint64, bool) {
	for _, line := range strings.Split(procStatus, "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		hexStr := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
		if hexStr == "" {
			return 0, false
		}
		v, err := strconv.ParseUint(hexStr, 16, 64)
		if err != nil {
			return 0, false
		}
		return v, true
	}
	return 0, false
}

func hasLinuxCapNetRaw(capEff uint64) bool {
	return (capEff & (uint64(1) << linuxCapNetRawBit)) != 0
}

type darwinPreflightFacts struct {
	Interfaces            []string
	Username              string
	BPFDeviceExists       bool
	BPFGroupName          string
	BPFMode               uint32
	ChmodBPFInstalled     bool
	AccessBPFGroupExists  bool
	UserInGroupConfigured bool
	UserInGroupActive     bool
	BPFOpenOK             bool
	BPFOpenPermDenied     bool
	BPFOpenBusy           bool
	BPFOpenError          string
}

func evaluateDarwinPreflight(f darwinPreflightFacts) model.CapturePreflight {
	ifaces := append([]string(nil), f.Interfaces...)
	sort.Strings(ifaces)

	userDisplay := strings.TrimSpace(f.Username)
	if userDisplay == "" {
		userDisplay = "$USER"
	}

	checks := make([]model.PreflightCheck, 0, 4)

	// 1. Network interfaces.
	if len(ifaces) > 0 {
		checks = append(checks, model.PreflightCheck{
			ID:     "interfaces",
			Label:  "Interfaces de red activas",
			Status: model.PreflightStatusOK,
			Detail: fmt.Sprintf("%d interfaz(ces) elegible(s): %s", len(ifaces), strings.Join(ifaces, ", ")),
		})
	} else {
		checks = append(checks, model.PreflightCheck{
			ID:     "interfaces",
			Label:  "Interfaces de red activas",
			Status: model.PreflightStatusFail,
			Detail: "No se detectaron interfaces de red activas con dirección IP utilizable.",
		})
	}

	// 2. /dev/bpf* permissions & ChmodBPF.
	bpfGroup := f.BPFGroupName
	if bpfGroup == "" {
		bpfGroup = "desconocido"
	}
	bpfGroupReadable := (f.BPFMode & 0o040) != 0
	switch {
	case f.BPFOpenOK:
		detail := "Permisos de lectura en /dev/bpf* operativos."
		if f.BPFDeviceExists && f.BPFGroupName != "" {
			detail = fmt.Sprintf("/dev/bpf0 pertenece al grupo %s (%04o).", f.BPFGroupName, f.BPFMode&0o777)
		}
		checks = append(checks, model.PreflightCheck{
			ID:     "bpf_permissions",
			Label:  "Permisos de /dev/bpf* y ChmodBPF",
			Status: model.PreflightStatusOK,
			Detail: detail,
		})
	case !f.BPFDeviceExists:
		checks = append(checks, model.PreflightCheck{
			ID:     "bpf_permissions",
			Label:  "Permisos de /dev/bpf* y ChmodBPF",
			Status: model.PreflightStatusFail,
			Detail: "No se encontró /dev/bpf0 en el sistema.",
		})
	case f.BPFGroupName == "access_bpf" && bpfGroupReadable:
		status := model.PreflightStatusOK
		detail := fmt.Sprintf("/dev/bpf0 permite lectura al grupo access_bpf (%04o).", f.BPFMode&0o777)
		if !f.ChmodBPFInstalled {
			status = model.PreflightStatusWarn
			detail += " No se detectó el LaunchDaemon ChmodBPF; tras reiniciar podrían revertirse."
		}
		checks = append(checks, model.PreflightCheck{
			ID:     "bpf_permissions",
			Label:  "Permisos de /dev/bpf* y ChmodBPF",
			Status: status,
			Detail: detail,
		})
	case f.ChmodBPFInstalled || f.AccessBPFGroupExists:
		checks = append(checks, model.PreflightCheck{
			ID:     "bpf_permissions",
			Label:  "Permisos de /dev/bpf* y ChmodBPF",
			Status: model.PreflightStatusWarn,
			Detail: fmt.Sprintf("Se detectó ChmodBPF o el grupo access_bpf, pero /dev/bpf0 aún pertenece a %s (%04o).", bpfGroup, f.BPFMode&0o777),
		})
	default:
		checks = append(checks, model.PreflightCheck{
			ID:     "bpf_permissions",
			Label:  "Permisos de /dev/bpf* y ChmodBPF",
			Status: model.PreflightStatusFail,
			Detail: fmt.Sprintf("/dev/bpf0 pertenece a %s (%04o) y no se detectó ChmodBPF ni el grupo access_bpf.", bpfGroup, f.BPFMode&0o777),
		})
	}

	// 3. Group membership (configured vs active session).
	switch {
	case f.BPFOpenOK:
		checks = append(checks, model.PreflightCheck{
			ID:     "group_membership",
			Label:  "Pertenencia al grupo access_bpf",
			Status: model.PreflightStatusOK,
			Detail: "La sesión actual cuenta con permiso de lectura BPF.",
		})
	case f.UserInGroupActive:
		checks = append(checks, model.PreflightCheck{
			ID:     "group_membership",
			Label:  "Pertenencia al grupo access_bpf",
			Status: model.PreflightStatusOK,
			Detail: fmt.Sprintf("El usuario %s tiene el grupo access_bpf activo en esta sesión.", userDisplay),
		})
	case f.UserInGroupConfigured:
		checks = append(checks, model.PreflightCheck{
			ID:     "group_membership",
			Label:  "Pertenencia al grupo access_bpf",
			Status: model.PreflightStatusWarn,
			Detail: fmt.Sprintf("El usuario %s ya figura en access_bpf, pero el cambio aún no está activo en la sesión actual.", userDisplay),
		})
	case f.AccessBPFGroupExists:
		checks = append(checks, model.PreflightCheck{
			ID:     "group_membership",
			Label:  "Pertenencia al grupo access_bpf",
			Status: model.PreflightStatusFail,
			Detail: fmt.Sprintf("El usuario %s no pertenece al grupo access_bpf.", userDisplay),
		})
	default:
		checks = append(checks, model.PreflightCheck{
			ID:     "group_membership",
			Label:  "Pertenencia al grupo access_bpf",
			Status: model.PreflightStatusFail,
			Detail: "El grupo access_bpf aún no existe en macOS.",
		})
	}

	// 4. Ground-truth BPF open check.
	switch {
	case f.BPFOpenOK:
		checks = append(checks, model.PreflightCheck{
			ID:     "bpf_open",
			Label:  "Lectura de dispositivo /dev/bpf*",
			Status: model.PreflightStatusOK,
			Detail: "Apertura de prueba correcta (dispositivo cerrado de inmediato).",
		})
	case f.BPFOpenBusy:
		checks = append(checks, model.PreflightCheck{
			ID:     "bpf_open",
			Label:  "Lectura de dispositivo /dev/bpf*",
			Status: model.PreflightStatusFail,
			Detail: "Todos los dispositivos /dev/bpf* están ocupados en este momento.",
		})
	case f.BPFOpenPermDenied:
		checks = append(checks, model.PreflightCheck{
			ID:     "bpf_open",
			Label:  "Lectura de dispositivo /dev/bpf*",
			Status: model.PreflightStatusFail,
			Detail: "Permiso denegado al abrir /dev/bpf* (EACCES).",
		})
	default:
		errMsg := strings.TrimSpace(f.BPFOpenError)
		if errMsg == "" {
			errMsg = "no se pudo abrir ningún dispositivo /dev/bpf*"
		}
		checks = append(checks, model.PreflightCheck{
			ID:     "bpf_open",
			Label:  "Lectura de dispositivo /dev/bpf*",
			Status: model.PreflightStatusFail,
			Detail: errMsg,
		})
	}

	ready := len(ifaces) > 0 && f.BPFOpenOK
	if ready {
		return model.CapturePreflight{
			OS:         "darwin",
			Ready:      true,
			Summary:    "Tu equipo macOS cumple todos los requisitos para activar la captura pasiva.",
			Checks:     checks,
			Interfaces: ifaces,
		}
	}

	var steps []model.RemediationStep
	if len(ifaces) == 0 {
		steps = append(steps, model.RemediationStep{
			Title:  "Conectar una interfaz de red",
			Detail: "Activa Wi-Fi o Ethernet con una dirección IP válida y vuelve a verificar.",
		})
	}

	summary := "Tu equipo macOS necesita permisos de lectura en /dev/bpf* para capturar handshakes."
	if !f.BPFOpenOK {
		addUserCmd := fmt.Sprintf("sudo dseditgroup -o edit -a %s -t user access_bpf", shellQuotePOSIX(userDisplay))
		switch {
		case f.BPFOpenBusy:
			summary = "Todos los dispositivos /dev/bpf* están ocupados temporalmente."
			steps = append(steps, model.RemediationStep{
				Title:  "Liberar dispositivos BPF ocupados",
				Detail: "Cierra temporalmente otras herramientas de captura (como Wireshark o tcpdump) y pulsa «Verificar de nuevo».",
			})
		case !f.ChmodBPFInstalled && !f.AccessBPFGroupExists:
			summary = "Falta instalar ChmodBPF en macOS para habilitar lectura sin administrador en /dev/bpf*."
			steps = append(steps,
				model.RemediationStep{
					Title:   "Instalar ChmodBPF (recomendado con Homebrew)",
					Detail:  "Crea el grupo access_bpf, ajusta permisos en /dev/bpf* y añade tu usuario automáticamente (también disponible en el instalador oficial de Wireshark).",
					Command: "brew install --cask wireshark-chmodbpf",
					URL:     "https://www.wireshark.org/download.html",
				},
				model.RemediationStep{
					Title:   "Asegurar pertenencia al grupo access_bpf",
					Detail:  "Si instalaste ChmodBPF manualmente y tu usuario aún no aparece en el grupo, ejecútalo en Terminal.",
					Command: addUserCmd,
				},
				model.RemediationStep{
					Title:  "Cerrar sesión y reabrir pqc-monitor",
					Detail: "Cierra tu sesión de macOS (o reinicia el Mac) para que el nuevo grupo se aplique, vuelve a abrir pqc-monitor y pulsa «Verificar de nuevo».",
				},
			)
		case f.UserInGroupConfigured && !f.UserInGroupActive:
			summary = "Tu usuario ya pertenece a access_bpf, pero falta reiniciar sesión para activar el grupo."
			if f.BPFGroupName != "access_bpf" || !bpfGroupReadable {
				steps = append(steps, model.RemediationStep{
					Title:   "Verificar o instalar ChmodBPF",
					Detail:  "Asegúrate de que /dev/bpf* se asigne al grupo access_bpf al iniciar el sistema.",
					Command: "brew install --cask wireshark-chmodbpf",
				})
			}
			steps = append(steps, model.RemediationStep{
				Title:  "Cerrar sesión y volver a entrar en macOS",
				Detail: "macOS no aplica nuevos grupos a una sesión ya iniciada. Cierra sesión (o reinicia el Mac), abre de nuevo pqc-monitor y pulsa «Verificar de nuevo».",
			})
		case f.AccessBPFGroupExists && !f.UserInGroupConfigured:
			summary = "El grupo access_bpf existe, pero tu usuario aún no pertenece a él."
			steps = append(steps, model.RemediationStep{
				Title:   "Añadir tu usuario al grupo access_bpf",
				Detail:  "Ejecuta este comando en Terminal para conceder lectura de /dev/bpf* a tu usuario.",
				Command: addUserCmd,
			})
			if f.BPFGroupName != "access_bpf" || !bpfGroupReadable {
				steps = append(steps, model.RemediationStep{
					Title:   "Aplicar permisos a /dev/bpf* con ChmodBPF",
					Detail:  "Asegúrate de tener el LaunchDaemon ChmodBPF instalado y cargado.",
					Command: "brew install --cask wireshark-chmodbpf",
				})
			}
			steps = append(steps, model.RemediationStep{
				Title:  "Cerrar sesión y reabrir pqc-monitor",
				Detail: "Cierra sesión de macOS (o reinicia el Mac), vuelve a abrir pqc-monitor y pulsa «Verificar de nuevo».",
			})
		default:
			summary = "Los permisos actuales de /dev/bpf* no permiten lectura a tu usuario."
			steps = append(steps,
				model.RemediationStep{
					Title:   "Instalar o recargar ChmodBPF",
					Detail:  "Aplica los permisos de grupo access_bpf sobre /dev/bpf* al arrancar.",
					Command: "brew install --cask wireshark-chmodbpf",
					URL:     "https://www.wireshark.org/download.html",
				},
				model.RemediationStep{
					Title:  "Reiniciar sesión y volver a verificar",
					Detail: "Tras reiniciar el equipo o recargar el servicio ChmodBPF, abre pqc-monitor y pulsa «Verificar de nuevo».",
				},
			)
		}
	} else if len(ifaces) == 0 {
		summary = "No hay interfaces de red activas disponibles para captura."
	}

	return model.CapturePreflight{
		OS:         "darwin",
		Ready:      false,
		Summary:    summary,
		Checks:     checks,
		Steps:      steps,
		Interfaces: ifaces,
	}
}

type linuxPreflightFacts struct {
	Interfaces         []string
	ExecutablePath     string
	HasCapNetRaw       bool
	CapEffKnown        bool
	AFPacketOK         bool
	AFPacketPermDenied bool
	AFPacketError      string
	InContainer        bool
	InFlatpak          bool
	IsRoot             bool
}

func evaluateLinuxPreflight(f linuxPreflightFacts) model.CapturePreflight {
	ifaces := append([]string(nil), f.Interfaces...)
	sort.Strings(ifaces)

	checks := make([]model.PreflightCheck, 0, 4)

	// 1. Network interfaces.
	if len(ifaces) > 0 {
		checks = append(checks, model.PreflightCheck{
			ID:     "interfaces",
			Label:  "Interfaces de red activas",
			Status: model.PreflightStatusOK,
			Detail: fmt.Sprintf("%d interfaz(ces) elegible(s): %s", len(ifaces), strings.Join(ifaces, ", ")),
		})
	} else {
		checks = append(checks, model.PreflightCheck{
			ID:     "interfaces",
			Label:  "Interfaces de red activas",
			Status: model.PreflightStatusFail,
			Detail: "No se detectaron interfaces de red activas con dirección IP utilizable.",
		})
	}

	// 2. CAP_NET_RAW capability.
	switch {
	case f.HasCapNetRaw || f.IsRoot || f.AFPacketOK:
		detail := "La capacidad efectiva CAP_NET_RAW está presente en este proceso."
		if f.IsRoot && !f.HasCapNetRaw {
			detail = "El proceso cuenta con permisos de captura de red."
		}
		checks = append(checks, model.PreflightCheck{
			ID:     "cap_net_raw",
			Label:  "Capacidad CAP_NET_RAW",
			Status: model.PreflightStatusOK,
			Detail: detail,
		})
	case f.CapEffKnown:
		checks = append(checks, model.PreflightCheck{
			ID:     "cap_net_raw",
			Label:  "Capacidad CAP_NET_RAW",
			Status: model.PreflightStatusFail,
			Detail: "El proceso actual no tiene la capacidad efectiva CAP_NET_RAW.",
		})
	default:
		checks = append(checks, model.PreflightCheck{
			ID:     "cap_net_raw",
			Label:  "Capacidad CAP_NET_RAW",
			Status: model.PreflightStatusWarn,
			Detail: "No se pudo leer CapEff en /proc/self/status.",
		})
	}

	// 3. AF_PACKET probe.
	switch {
	case f.AFPacketOK:
		checks = append(checks, model.PreflightCheck{
			ID:     "af_packet",
			Label:  "Socket AF_PACKET",
			Status: model.PreflightStatusOK,
			Detail: "Apertura de prueba de socket AF_PACKET correcta (cerrado de inmediato).",
		})
	case f.AFPacketPermDenied:
		checks = append(checks, model.PreflightCheck{
			ID:     "af_packet",
			Label:  "Socket AF_PACKET",
			Status: model.PreflightStatusFail,
			Detail: "Permiso denegado al abrir socket AF_PACKET (EPERM).",
		})
	default:
		errMsg := strings.TrimSpace(f.AFPacketError)
		if errMsg == "" {
			errMsg = "no se pudo abrir el socket AF_PACKET"
		}
		checks = append(checks, model.PreflightCheck{
			ID:     "af_packet",
			Label:  "Socket AF_PACKET",
			Status: model.PreflightStatusFail,
			Detail: errMsg,
		})
	}

	// 4. Optional sandbox / container warning when capture failed.
	if !f.AFPacketOK && (f.InContainer || f.InFlatpak) {
		detail := "Se detectó ejecución dentro de un contenedor; puede requerir --cap-add=NET_RAW."
		if f.InFlatpak {
			detail = "Se detectó un sandbox Flatpak; las capacidades de red suelen estar restringidas dentro del sandbox."
		}
		checks = append(checks, model.PreflightCheck{
			ID:     "environment",
			Label:  "Entorno aislado",
			Status: model.PreflightStatusWarn,
			Detail: detail,
		})
	}

	ready := len(ifaces) > 0 && f.AFPacketOK
	if ready {
		return model.CapturePreflight{
			OS:         "linux",
			Ready:      true,
			Summary:    "Tu equipo Linux cumple todos los requisitos para activar la captura pasiva.",
			Checks:     checks,
			Interfaces: ifaces,
		}
	}

	var steps []model.RemediationStep
	if len(ifaces) == 0 {
		steps = append(steps, model.RemediationStep{
			Title:  "Conectar una interfaz de red",
			Detail: "Activa una interfaz de red con IP asignada y vuelve a verificar.",
		})
	}

	summary := "Falta la capacidad CAP_NET_RAW en el binario de pqc-monitor para capturar handshakes."
	if !f.AFPacketOK {
		exePath := strings.TrimSpace(f.ExecutablePath)
		if exePath == "" {
			exePath = "pqc-monitor"
		}
		setcapCmd := fmt.Sprintf("sudo setcap cap_net_raw+ep %s", shellQuotePOSIX(exePath))
		steps = append(steps,
			model.RemediationStep{
				Title:   "Conceder la capacidad cap_net_raw al binario",
				Detail:  "Asigna únicamente CAP_NET_RAW al ejecutable actual sin ejecutar pqc-monitor como root.",
				Command: setcapCmd,
			},
			model.RemediationStep{
				Title:  "Reiniciar pqc-monitor y verificar",
				Detail: "Cierra y vuelve a abrir pqc-monitor para que arranque con la capacidad aplicada, luego pulsa «Verificar de nuevo».",
			},
		)
		if f.InContainer {
			steps = append(steps, model.RemediationStep{
				Title:  "Permiso en contenedor",
				Detail: "Si ejecutas en Docker/Podman, añade --cap-add=NET_RAW al arrancar el contenedor.",
			})
		} else if f.InFlatpak {
			steps = append(steps, model.RemediationStep{
				Title:  "Sandbox Flatpak",
				Detail: "Si el sandbox bloquea AF_PACKET, ejecuta el binario nativo fuera de Flatpak con setcap aplicado.",
			})
		}
	} else if len(ifaces) == 0 {
		summary = "No hay interfaces de red activas disponibles para captura."
	}

	return model.CapturePreflight{
		OS:         "linux",
		Ready:      false,
		Summary:    summary,
		Checks:     checks,
		Steps:      steps,
		Interfaces: ifaces,
	}
}

type windowsPreflightFacts struct {
	NpcapDLLFound   bool
	NpcapLoadError  string
	AdapterCount    int
	Interfaces      []string
	OpenOK          bool
	AdminRestricted bool
	OpenError       string
}

func evaluateWindowsPreflight(f windowsPreflightFacts) model.CapturePreflight {
	ifaces := append([]string(nil), f.Interfaces...)
	sort.Strings(ifaces)

	checks := make([]model.PreflightCheck, 0, 2)

	// 1. Npcap installation.
	switch {
	case f.NpcapDLLFound && f.NpcapLoadError == "":
		checks = append(checks, model.PreflightCheck{
			ID:     "npcap_installed",
			Label:  "Instalación de Npcap",
			Status: model.PreflightStatusOK,
			Detail: `Biblioteca Npcap (System32\Npcap\wpcap.dll) detectada.`,
		})
	case !f.NpcapDLLFound:
		checks = append(checks, model.PreflightCheck{
			ID:     "npcap_installed",
			Label:  "Instalación de Npcap",
			Status: model.PreflightStatusFail,
			Detail: `Npcap no está instalado (no se encontró System32\Npcap\wpcap.dll).`,
		})
	default:
		checks = append(checks, model.PreflightCheck{
			ID:     "npcap_installed",
			Label:  "Instalación de Npcap",
			Status: model.PreflightStatusFail,
			Detail: fmt.Sprintf("No se pudo cargar wpcap.dll: %s", f.NpcapLoadError),
		})
	}

	// 2. Unprivileged adapter access.
	switch {
	case !f.NpcapDLLFound || f.NpcapLoadError != "":
		checks = append(checks, model.PreflightCheck{
			ID:     "npcap_access",
			Label:  "Acceso sin privilegios a adaptadores",
			Status: model.PreflightStatusFail,
			Detail: "Requiere tener Npcap instalado previamente.",
		})
	case f.OpenOK:
		detail := "Acceso sin privilegios a los adaptadores de Npcap verificado."
		if len(ifaces) > 0 {
			detail = fmt.Sprintf("Acceso verificado en %d adaptador(es): %s", len(ifaces), strings.Join(ifaces, ", "))
		}
		checks = append(checks, model.PreflightCheck{
			ID:     "npcap_access",
			Label:  "Acceso sin privilegios a adaptadores",
			Status: model.PreflightStatusOK,
			Detail: detail,
		})
	case f.AdminRestricted:
		checks = append(checks, model.PreflightCheck{
			ID:     "npcap_access",
			Label:  "Acceso sin privilegios a adaptadores",
			Status: model.PreflightStatusFail,
			Detail: "Npcap está restringido a administradores o el servicio npcap no concede acceso al usuario actual.",
		})
	case f.AdapterCount == 0:
		checks = append(checks, model.PreflightCheck{
			ID:     "npcap_access",
			Label:  "Acceso sin privilegios a adaptadores",
			Status: model.PreflightStatusFail,
			Detail: "No se encontraron adaptadores de red activos elegibles en Npcap.",
		})
	default:
		errMsg := strings.TrimSpace(f.OpenError)
		if errMsg == "" {
			errMsg = "no se pudo abrir ningún adaptador de red en Npcap"
		}
		checks = append(checks, model.PreflightCheck{
			ID:     "npcap_access",
			Label:  "Acceso sin privilegios a adaptadores",
			Status: model.PreflightStatusFail,
			Detail: errMsg,
		})
	}

	ready := f.NpcapDLLFound && f.NpcapLoadError == "" && f.OpenOK
	if ready {
		return model.CapturePreflight{
			OS:         "windows",
			Ready:      true,
			Summary:    "Tu equipo Windows cumple todos los requisitos para activar la captura pasiva.",
			Checks:     checks,
			Interfaces: ifaces,
		}
	}

	var steps []model.RemediationStep
	var summary string

	switch {
	case !f.NpcapDLLFound || f.NpcapLoadError != "":
		summary = "Npcap no está instalado en Windows."
		steps = append(steps,
			model.RemediationStep{
				Title:  "Instalar Npcap sin restricción a administradores",
				Detail: "Descarga el instalador de Npcap y deja DESMARCADA la opción «Restrict Npcap driver's access to Administrators only».",
				URL:    "https://npcap.com",
			},
			model.RemediationStep{
				Title:  "Verificar de nuevo",
				Detail: "Al terminar la instalación, pulsa «Verificar de nuevo» para comprobar el acceso sin reiniciar pqc-monitor.",
			},
		)
	case f.AdminRestricted:
		summary = "Npcap está instalado pero restringido a administradores."
		steps = append(steps,
			model.RemediationStep{
				Title:   "Comprobar estado del servicio Npcap",
				Detail:  "Opcionalmente verifica en Símbolo del sistema / PowerShell que el servicio npcap esté en ejecución (RUNNING).",
				Command: "sc query npcap",
			},
			model.RemediationStep{
				Title:  "Reinstalar Npcap permitiendo usuarios estándar",
				Detail: "Ejecuta el instalador de Npcap y asegúrate de dejar DESMARCADA la opción «Restrict Npcap driver's access to Administrators only».",
				URL:    "https://npcap.com",
			},
			model.RemediationStep{
				Title:  "Verificar de nuevo",
				Detail: "Tras actualizar la configuración de Npcap, pulsa «Verificar de nuevo».",
			},
		)
	default:
		summary = "No se encontraron adaptadores de red utilizables en Npcap."
		steps = append(steps, model.RemediationStep{
			Title:  "Comprobar conexión de red",
			Detail: "Asegúrate de tener un adaptador Wi-Fi o Ethernet activo con dirección IP y pulsa «Verificar de nuevo».",
		})
	}

	return model.CapturePreflight{
		OS:         "windows",
		Ready:      false,
		Summary:    summary,
		Checks:     checks,
		Steps:      steps,
		Interfaces: ifaces,
	}
}

func evaluateUnsupportedPreflight(goos string) model.CapturePreflight {
	return model.CapturePreflight{
		OS:      goos,
		Ready:   false,
		Summary: "La captura pasiva no está soportada en este sistema operativo.",
		Checks: []model.PreflightCheck{
			{
				ID:     "os_support",
				Label:  "Soporte del sistema operativo",
				Status: model.PreflightStatusFail,
				Detail: fmt.Sprintf("La captura pasiva solo está disponible en macOS, Linux y Windows (actual: %s).", goos),
			},
		},
	}
}
