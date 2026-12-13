# Detección y bloqueo de intrusiones con Suricata, Wazuh y FortiGate

![Suricata](https://img.shields.io/badge/Suricata-8.0.3-orange?style=for-the-badge)
![Wazuh](https://img.shields.io/badge/Wazuh-4.9.0-blue?style=for-the-badge)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=for-the-badge&logo=docker&logoColor=white)
![MITRE](https://img.shields.io/badge/MITRE-ATT%26CK-red?style=for-the-badge)
![Modo](https://img.shields.io/badge/modo-IDS%20%7C%20IPS-green?style=for-the-badge)

> Detecta las tres etapas de una intrusión (reconocimiento, movimiento lateral y comando y control) y bloquea automáticamente el reconocimiento.

**Suricata** corre en Docker en modo **IDS o IPS**, **Wazuh** correlaciona sus alertas con los logs del **FortiGate**, y cada regla propia está mapeada a una técnica de **MITRE ATT&CK**.

Proyecto del *Reto 3 – Tráfico fantasma | Atlántico Logistics (Colón)*, Istmo SOC – Técnicas de Seguridad Informática I (EID1067). NIST CSF 2.0: Detectar y Responder.

---

## Tabla de contenidos

1. [Características clave](#características-clave)
2. [Stack](#stack)
3. [Estado de los objetivos](#estado-de-los-objetivos)
4. [Reglas implementadas](#reglas-implementadas)
5. [Cómo funciona](#cómo-funciona)
6. [Levantar el proyecto en local](#levantar-el-proyecto-en-local)
7. [Esquema de alerta (eve.json)](#esquema-de-alerta-evejson)
8. [Estructura del repositorio](#estructura-del-repositorio)
9. [Pruebas de validación](#pruebas-de-validación)
10. [Documentación técnica](#documentación-técnica)
11. [Créditos](#créditos)

---

## Características clave

- 🛡️ **Detección:** 5 reglas propias con MITRE ATT&CK y soporte para Emerging Threats Open (69 602 reglas descargadas y probadas).
- 🚫 **Bloqueo:** modo IPS con NFQUEUE; la regla de escaneo SYN descarta paquetes (`drop`).
- 🔗 **Correlación:** Wazuh une las alertas de Suricata, el syslog del FortiGate y los eventos de WIN-SRV22.
- 🎯 **Estándar:** cada regla indica su táctica y técnica de MITRE ATT&CK.
- 🐳 **Portable:** configuración, reglas y logs en volúmenes de Docker; se edita desde el host sin reconstruir la imagen.
- 📊 **Visibilidad:** alertas en `eve.json` y panel de Threat Hunting en Wazuh.

---

## Stack

| Capa | Tecnología |
|---|---|
| Detección / prevención | Suricata 8.0.3 (IDS con `-i`, IPS con NFQUEUE `-q`) |
| Reglas | Emerging Threats Open (`suricata-update`) + `rules/local.rules` propias |
| Contenedores | Docker + Docker Compose v2 (`network_mode: host`) |
| Imagen base | Ubuntu 26.04 → `local/suricata:ubuntu2604` |
| SIEM | Wazuh 4.9.0 (single-node, en Docker) |
| Perímetro | FortiGate-VM64 · FortiOS 8.0.1 (VIPs, política WAN→LAN, syslog) |
| Endpoint | WIN-SRV22 con agente Wazuh 4.9.0 |
| Atacante simulado | Kali Linux (Nmap, smbclient, curl) |
| Bloqueo en línea | `iptables` + NFQUEUE |

---

## Estado de los objetivos

| # | Objetivo | Estado |
|---|---|---|
| 1 | Suricata con ET Open sobre la LAN y `eve.json` hacia Wazuh | **Cumplido**: ET Open cargado (69 602 reglas) y `eve.json` leído por Wazuh. En la configuración final solo se carga `local.rules` para reducir el ruido |
| 2 | Al menos 5 reglas Suricata propias | **Cumplido**: las 5 firmas generaron alerta |
| 3 | Correlacionar alertas de Suricata con logs del FortiGate | Parcial: el syslog del FortiGate llega al dashboard de Wazuh; falta confirmar la sesión de Kali en *Forward Traffic* |
| 4 | Bloqueo automático o modo IPS en línea | Parcial avanzado: IPS activo y bloqueos registrados |
| 5 | Análisis de PCAP y métricas MTTD/MTTR | **Cumplido en modo IDS**: línea de tiempo y MTTD de las 5 fases. MTTD/MTTR en IPS no medido |

### Limitaciones conocidas

- ET Open se descargó y se cargó, pero la configuración final usa solo `local.rules`. Para reactivarlo: añadir `suricata.rules` a `rule-files` en `suricata.yaml` y validar con `suricata -T`.
- El modo IPS protege el tráfico dirigido a la Ubuntu, no a WIN-SRV22.
- Las reglas 2 a 5 alertan solo en modo IDS (con `-q 0` Suricata deja de capturar por `ens37`).
- Las reglas de `iptables` y el modo promiscuo de `ens37` no persisten tras reiniciar.
- Los MTTD son mediciones únicas (una ronda por fase).

### Trabajo futuro

- Medir MTTD y MTTR en modo IPS con una captura `ips.pcap` (idealmente 3 rondas).
- Proteger WIN-SRV22: bloquear la IP de Kali en el FortiGate o usar respuesta activa de Wazuh en el agente de Windows.
- Persistir `iptables` (`netfilter-persistent`) y el modo promiscuo (servicio systemd).
- Confirmar en Wazuh las 5 alertas LAB y la sesión de Kali en los logs del FortiGate.
- Alcance de excelencia: DMZ con la tercera política del FortiGate y tablero de tráfico.

---

## Reglas implementadas

Archivo `rules/local.rules`, con SID desde `9000001`.

| # | Mensaje | Etapa | MITRE | SID | Acción |
|---|---|---|---|---|---|
| 1 | LAB RECON Escaneo de puertos SYN | Reconocimiento | T1046 | 9000001 | `drop` (IPS) |
| 2 | LAB LATERAL Ráfaga de conexiones SMB | Movimiento lateral | T1021.002 | 9000002 | `alert` |
| 3 | LAB C2 Beacon HTTP periódico | Comando y control | T1071.001 | 9000003 | `alert` |
| 4 | LAB C2 Consulta DNS sospechosa | Comando y control | T1071.004 | 9000004 | `alert` |
| 5 | LAB RECON User-Agent de herramienta ofensiva | Reconocimiento | T1595.002 | 9000005 | `alert` |

![local.rules](evidencias/14-local-rules.png)

> **Nota:** las reglas 3 y 4 vigilan el dominio ficticio `atlantico-fantasma.test`. Cámbialo por los dominios que quieras monitorear y ajusta los `threshold` al tráfico normal de tu red.

---

## Cómo funciona

```mermaid
flowchart LR
    K[Kali Linux<br/>Atacante - WAN] -->|Nmap, SMB, HTTP| F[FortiGate-VM64<br/>port1 WAN / port2 LAN]
    F -->|VIP, NAT disable| L{{LAN 192.168.10.0/24}}
    L --> U[UBU-SOC 192.168.10.10<br/>Suricata + Wazuh en Docker]
    L --> W[WIN-SRV22 192.168.10.20<br/>Agente Wazuh 4.9.0]
    F -. syslog UDP 514 .-> U
```

**Tres responsabilidades separadas:**

1. **Detectar:** Suricata analiza el tráfico con ET Open y `local.rules` y escribe las alertas en `logs/eve.json`.
2. **Correlacionar:** Wazuh lee `eve.json`, recibe el syslog del FortiGate y los eventos del agente en WIN-SRV22.
3. **Responder:** con `SURICATA_MODE=ips`, Suricata arranca con `-q 0` y las reglas `drop` descartan los paquetes desviados a NFQUEUE.

Con `nat disable` en la política WAN→LAN, Suricata ve la **IP real del atacante**.

![Suricata en modo IPS con NFQUEUE](evidencias/22-ips-nfqueue-activo.png)

> **Limitaciones del modo IPS:**
>
> - El servidor no es gateway: el `drop` protege el tráfico dirigido a él, no a WIN-SRV22.
> - Con `-q 0`, las reglas 2 a 5 alertan solo en modo IDS.
> - Los primeros paquetes hasta cumplir el `threshold` sí pasan.
> - Las reglas de `iptables` no persisten tras reiniciar.

---

## Levantar el proyecto en local

### Prerrequisitos

- Ubuntu con Docker y Docker Compose v2
- `vm.max_map_count=262144` (lo exige el indexador de Wazuh)
- Interfaz de captura (`ens37` en el laboratorio) en modo promiscuo
- `iptables` en el host (solo para modo IPS)

### Variables de entorno (`docker-compose.yml`)

| Variable | Qué hace | Ejemplo |
|---|---|---|
| `SURICATA_IFACE` | Interfaz que Suricata analiza en modo IDS | `ens37` |
| `SURICATA_MODE` | `ips` activa NFQUEUE; otro valor arranca en IDS | `ips` |
| `SURICATA_NFQ` | Cola NFQUEUE (por defecto `0`) | `0` |

### Suricata

```bash
git clone https://github.com/dylxnxx06/Proyecto.git
cd Proyecto
docker compose up -d --build
docker logs -f suricata-ids

# Reglas Emerging Threats Open
docker exec suricata-ids suricata-update
docker exec suricata-ids suricatasc -c reload-rules

# Validar antes de cada reinicio
docker exec suricata-ids suricata -T -c /etc/suricata/suricata.yaml
tail -n 10 logs/eve.json
```

![docker-compose.yml de Suricata](evidencias/11-docker-compose-suricata.png)

### Modo IPS

```bash
sudo iptables -I INPUT 1 -p tcp --dport 22 -j ACCEPT          # no perder SSH
sudo iptables -A INPUT  -j NFQUEUE --queue-num 0 --queue-bypass
sudo iptables -A OUTPUT -j NFQUEUE --queue-num 0 --queue-bypass
docker top suricata-ids | grep -i suricata                    # debe mostrar -q 0
```

### Wazuh, agente y FortiGate

La instalación de Wazuh, el agente de Windows y la configuración del FortiGate están paso a paso en [`INFORME.md`](INFORME.md) (secciones 4, 5 y 6).

---

## Esquema de alerta (eve.json)

Cada detección se guarda en `logs/eve.json` como un evento JSON. Este es el formato de un bloqueo real del escaneo de Kali en modo IPS (campos principales):

```json
{
  "timestamp": "2026-12-03T13:26:16.069960+0000",
  "event_type": "alert",
  "src_ip": "192.168.198.154",
  "src_port": 62022,
  "dest_ip": "192.168.10.10",
  "dest_port": 601,
  "proto": "TCP",
  "alert": {
    "action": "blocked",
    "gid": 1,
    "signature_id": 9000001,
    "rev": 3,
    "signature": "LAB RECON Escaneo de puertos SYN",
    "category": "Detection of a Network Scan",
    "severity": 3,
    "metadata": {
      "mitre_tactic_id": ["TA0043"],
      "mitre_technique_id": ["T1046"]
    }
  },
  "direction": "to_server"
}
```

---

## Estructura del repositorio

```text
Proyecto/
├── README.md             ← esta guía
├── INFORME.md            ← informe técnico completo del reto
├── Dockerfile            ← imagen local/suricata:ubuntu2604
├── docker-compose.yml    ← servicio suricata-ids
├── entrypoint.sh         ← modo IDS (-i) o IPS (-q) según SURICATA_MODE
├── config/               ← suricata.yaml y configuración
├── rules/                ← local.rules (reglas propias)
└── evidencias/           ← capturas del informe
```

Los logs, los certificados de Wazuh, `eve.json`, `suricata.rules` y los PCAP no se publican.

---

## Pruebas de validación

Desde Kali, contra los VIP del FortiGate (nunca contra su IP de administración):

| Prueba | Origen | Regla que debe saltar |
|---|---|---|
| `nmap -sS -Pn -p 1-1000 <VIP_UBUNTU>` | Kali | 1 (escaneo SYN) |
| Ráfaga de `nc -zvn -w1 <VIP_WINSRV> 445` | Kali | 2 (SMB) |
| Beacon HTTP cada 60 s al dominio ficticio | WIN-SRV22 | 3 (C2 HTTP) |
| `nslookup atlantico-fantasma.test` | WIN-SRV22 | 4 (C2 DNS) |
| `curl -A "sqlmap/1.5" http://<VIP_UBUNTU>:8080/` | Kali | 5 (User-Agent) |

Resultado: las 5 firmas aparecen en `eve.json`.

![Las 5 firmas LAB en eve.json](evidencias/17-eve-5-firmas-lab.png)

Tiempo de detección medido en modo IDS (3-dic-2026, UTC):

| Fase | Técnica | T0 (primer paquete) | T1 (alerta) | MTTD |
|---|---|---|---|---|
| Escaneo SYN | T1046 | 10:12:18.299541 | 10:12:18.381591 | 0,082 s |
| SMB | T1021.002 | 10:12:20.670661 | 10:12:24.515961 | 3,845 s |
| User-Agent | T1595.002 | 10:12:24.744561 | 10:12:25.016463 | 0,272 s |
| DNS | T1071.004 | 10:39:19.198850 | 10:39:19.198857 | < 1 ms |
| Beacon | T1071.001 | 10:40:35.029605 | 10:43:35.139233 | 180,110 s |

> **Nota:** el beacon tarda unos 3 minutos por diseño, porque el umbral `count 4, seconds 300` detecta por periodicidad (4.ª petición). La mediana es 0,272 s.

En modo IPS, el escaneo de Kali queda bloqueado (`"action":"blocked"`, SID 9000001, T1046):

```bash
tr -d '\0' < logs/eve.json | grep -a '"action":"blocked"' | tail -n 3
```

![Alertas blocked en eve.json](evidencias/21-eve-blocked.png)

Los comandos completos de cada prueba están en [`INFORME.md`](INFORME.md) (sección 8).

---

## Documentación técnica

| Documento | Contenido |
|---|---|
| [`INFORME.md`](INFORME.md) | Informe completo del reto |
| [Arquitectura](INFORME.md#2-arquitectura) | Topología, VMs, IPs y NAT |
| [Wazuh e integración](INFORME.md#4-wazuh-e-integración-con-suricata) | Despliegue, lectura de `eve.json`, filtros |
| [FortiGate y syslog](INFORME.md#6-fortigate-y-syslog-objetivo-3) | Políticas, VIPs y logs |
| [Reglas propias](INFORME.md#7-reglas-suricata-propias-objetivo-2) | Reglas completas con su explicación |
| [Modo IPS](INFORME.md#9-modo-ips-con-nfqueue-objetivo-4) | NFQUEUE, `drop` y limitaciones |
| [Análisis PCAP](INFORME.md#10-análisis-pcap-y-línea-de-tiempo-objetivo-5) | Línea de tiempo del ataque |
| [MTTD y MTTR](INFORME.md#11-mttd-y-mttr) | Métricas de detección y respuesta |
| [Problemas y lecciones](INFORME.md#12-problemas-y-lecciones) | Errores encontrados y cómo se resolvieron |

---

## Créditos

Proyecto desarrollado por estudiantes para la materia Técnicas de Seguridad Informática I (EID1067), Istmo SOC.

- `<Nombre del integrante 1>`
- `<Nombre del integrante 2>`
