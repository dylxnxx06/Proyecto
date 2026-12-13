> Informe técnico del caso de laboratorio. Para usar el proyecto (instalación, configuración y modos IDS/IPS), consulta el [README](README.md).

# Reto 3 – Tráfico fantasma | Atlántico Logistics (Colón)

**Proyecto:** Istmo SOC – Técnicas de Seguridad Informática I (EID1067)
**Especialidad:** Red (Suricata IDS/IPS + FortiGate) · **NIST CSF 2.0:** Detectar, Responder
**Stack:** FortiGate-VM64 (FortiOS 8.0.1) · Suricata 8.0.3 · Wazuh 4.9.0 (ambos en Docker) · WIN-SRV22 · Kali Linux

> Horas en UTC. Sustituye `<VIP_UBUNTU>`, `<VIP_WINSRV>` e `<IP_KALI>` por las IP vigentes del segmento WAN (192.168.198.0/24).
> Requisitos previos en UBU-SOC: Docker, `vm.max_map_count=262144` y `ens37` en modo promiscuo.

## Resumen

Este informe documenta el despliegue de un sistema de detección y bloqueo de intrusiones para la naviera Atlántico Logistics (Colón). Combina **Suricata 8.0.3** en Docker (modo IDS e IPS), **Wazuh 4.9.0** como SIEM y un **FortiGate** como perímetro, y valida el conjunto con un ataque simulado desde Kali Linux. Las cinco reglas propias generaron alerta, y en modo IPS el escaneo de puertos quedó bloqueado. El MTTD se midió en modo IDS para las cinco fases; el MTTD/MTTR en modo IPS y la protección de WIN-SRV22 quedan como trabajo futuro [1][2][3][4].

## 1. Contexto y objetivos

Una naviera de la Zona Libre de Colón nota que el ancho de banda sube cada noche a las 3:00 a.m. El firewall dejó pasar al atacante y TI no ve lo que ocurre dentro de la red.

**Reto:** detectar las tres etapas de una intrusión (reconocimiento, movimiento lateral y C2) y bloquear al menos una automáticamente.

1. Suricata con Emerging Threats Open sobre la LAN y `eve.json` hacia Wazuh.
2. Al menos 5 reglas Suricata propias.
3. Correlacionar en Wazuh alertas de Suricata con logs del FortiGate.
4. Bloqueo automático o modo IPS en línea.
5. Analizar un PCAP y reconstruir la línea de tiempo (MTTD/MTTR).

| # | Estado |
|---|---|
| 1 | Cumplido: ET Open cargado (69 602 reglas) y `eve.json` leído por Wazuh. En la configuración final solo se carga `local.rules` |
| 2 | **Cumplido**: las 5 firmas generaron alerta |
| 3 | Parcial: el syslog del FortiGate llega a Wazuh; falta confirmar la sesión de Kali en Forward Traffic |
| 4 | Parcial avanzado: IPS NFQUEUE activo, regla 1 en `drop`, bloqueos registrados |
| 5 | Cumplido en modo IDS: línea de tiempo y MTTD de las 5 fases; MTTD/MTTR en IPS no medido |

![Enunciado del reto](evidencias/27-enunciado-del-reto.png)

## 2. Arquitectura

```mermaid
flowchart LR
    K[Kali Linux<br/>Atacante - WAN] -->|Nmap, SMB, HTTP| F[FortiGate-VM64<br/>port1 WAN / port2 LAN]
    F -->|VIP, NAT disable| L{{LAN 192.168.10.0/24}}
    L --> U[UBU-SOC 192.168.10.10<br/>Suricata + Wazuh en Docker]
    L --> W[WIN-SRV22 192.168.10.20<br/>Agente Wazuh 4.9.0]
    F -. syslog UDP 514 .-> U
```

| VM | Rol | IP |
|---|---|---|
| Kali Linux | Atacante externo | WAN 192.168.198.0/24 |
| FortiGate-VM64 (licencia de evaluación) | Perímetro, VIPs, logs | port2 192.168.10.1 · port3 192.168.20.1 (DMZ reservada) |
| UBU-SOC | Suricata (`network_mode: host`) + Wazuh | 192.168.10.10 (`ens37`) |
| WIN-SRV22 | Víctima con agente Wazuh | 192.168.10.20 |

- Con `nat disable` en la política WAN→LAN, Suricata ve la **IP real de Kali**. El VIP de la Ubuntu se traduce a `192.168.10.10`, por eso en el PCAP aparece esa IP aunque Kali haya atacado el VIP.
- La licencia de evaluación limita a 3 políticas: se usó una sola con ambos VIP como destino.
- Redes host-only aisladas: ningún ataque sale hacia terceros.

---

## 3. Suricata en Docker (objetivo 1)

Imagen propia `local/suricata:ubuntu2604` (Suricata 8.0.3 sobre Ubuntu 26.04), construida con el `Dockerfile` y el `entrypoint.sh` del repositorio.

```yaml
# docker-compose.yml
services:
  suricata:
    build:
      context: .
      dockerfile: Dockerfile
    image: local/suricata:ubuntu2604
    container_name: suricata-ids
    restart: unless-stopped
    network_mode: host
    environment:
      SURICATA_IFACE: ens37
    cap_add: [NET_ADMIN, NET_RAW, SYS_NICE]
    volumes:
      - ./config:/etc/suricata
      - ./rules:/var/lib/suricata
      - ./logs:/var/log/suricata
```

![docker-compose.yml de Suricata](evidencias/11-docker-compose-suricata.png)

```bash
cd ~/SOC/suricata-docker
docker compose up -d --build
docker logs -f suricata-ids

# Reglas Emerging Threats Open
docker exec suricata-ids suricata-update
docker exec suricata-ids suricatasc -c reload-rules

# Validar configuración tras cualquier cambio
docker exec suricata-ids suricata -T -c /etc/suricata/suricata.yaml
docker restart suricata-ids
sudo tail -n 10 ~/SOC/suricata-docker/logs/eve.json
```

![Build de Suricata](evidencias/03-suricata-build.png)
![ET Open: 69 602 reglas cargadas, 53 625 habilitadas](evidencias/04-suricata-et-open.png)
![Archivos de config, rules y logs](evidencias/05-suricata-archivos.png)
![eve.json](evidencias/06-eve-json.png)
![Validación de la configuración](evidencias/07-suricata-validacion.png)

Preparación del servidor: Docker y Docker Compose instalados y verificados.

![Instalación de Docker](evidencias/01-instalacion-docker.png)
![Versión de Compose, contenedores e interfaces](evidencias/02-docker-version-ip-link.png)

> **Nota sobre ET Open:** las 69 602 reglas se descargaron y se cargaron correctamente (captura 04). En la configuración final solo se carga `local.rules`: se comentó `suricata.rules` para eliminar el ruido de alertas genéricas como «SURICATA Ethertype unknown». Para reactivarlo se añade `suricata.rules` a `rule-files` y se valida con `suricata -T`.

## 4. Wazuh e integración con Suricata

```bash
cd ~/SOC/wazuh-manager/repo/single-node
docker compose -f generate-indexer-certs.yml run --rm generator   # certificados locales, no se publican
docker compose up -d
docker compose ps
docker exec single-node-wazuh.manager-1 /var/ossec/bin/wazuh-control status
```

Dashboard en `https://localhost`. Puertos del manager: 1514-1515/tcp (agentes), 514/udp (syslog del FortiGate), 55000/tcp (API).

`eve.json` se monta como solo lectura en el manager (`docker-compose.yml` de Wazuh):

```yaml
- /home/ubuntu-soc/SOC/suricata-docker/logs:/var/log/suricata:ro
```

Y se lee con este bloque en `config/wazuh_cluster/wazuh_manager.conf` (archivo **fuente del host**, nunca con `docker exec`, porque se vuelve a montar en cada reinicio):

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/suricata/eve.json</location>
</localfile>
```

```bash
docker compose restart wazuh.manager
docker exec single-node-wazuh.manager-1 ls -la /var/log/suricata/
docker exec single-node-wazuh.manager-1 grep -n "eve.json" /var/ossec/etc/ossec.conf
```

Filtros útiles en Threat Hunting:

```
NOT data.alert.signature: "SURICATA Ethertype unknown"
data.alert.signature: LAB*
full_log: *devname*
```

![Alertas de Suricata y eventos de WIN-SRV22 en Wazuh](evidencias/09-wazuh-threat-hunting.png)

La alerta «SURICATA Ethertype unknown» es del decoder base y se filtra para ver solo las reglas propias:

![Alertas Ethertype unknown en Threat Hunting](evidencias/25-wazuh-ethertype-unknown.png)

## 5. Agente Wazuh en WIN-SRV22

```powershell
New-NetIPAddress -InterfaceAlias "Ethernet0" -IPAddress 192.168.10.20 -PrefixLength 24 -DefaultGateway 192.168.10.1
Test-NetConnection 192.168.10.10 -Port 1514
Test-NetConnection 192.168.10.10 -Port 1515

$v = "4.9.0"
Invoke-WebRequest -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-$v-1.msi" -OutFile "$env:TEMP\wazuh-agent.msi"
msiexec.exe /i "$env:TEMP\wazuh-agent.msi" /q WAZUH_MANAGER="192.168.10.10" WAZUH_AGENT_NAME="WIN-SRV22"
NET START WazuhSvc
```

```bash
docker exec single-node-wazuh.manager-1 /var/ossec/bin/agent_control -l   # WIN-SRV22 Active
```

![Descarga del agente Wazuh 4.9.0](evidencias/08-agente-wazuh-descarga.png)

El agente reporta eventos de Windows (T1078 y T1531) desde el primer momento:

![Eventos de WIN-SRV22 en Wazuh](evidencias/24-wazuh-eventos-win-srv22.png)

## 6. FortiGate y syslog (objetivo 3)

```
config firewall policy
  edit 1
    set name "LAN-a-WAN"
    set srcintf "port2"
    set dstintf "port1"
    set srcaddr "all"
    set dstaddr "all"
    set action accept
    set schedule "always"
    set service "ALL"
    set nat enable
    set logtraffic all
  next
end

config firewall vip
  edit "VIP_UBUNTU_SOC"
    set extintf "port1"
    set extip <VIP_UBUNTU>
    set mappedip "192.168.10.10"
  next
  edit "VIP_WINSRV"
    set extintf "port1"
    set extip <VIP_WINSRV>
    set mappedip "192.168.10.20"
  next
end

config firewall policy
  edit 2
    set name "WAN-a-LAN-VIP"
    set srcintf "port1"
    set dstintf "port2"
    set srcaddr "all"
    set dstaddr "VIP_UBUNTU_SOC" "VIP_WINSRV"
    set action accept
    set schedule "always"
    set service "ALL"
    set nat disable
    set logtraffic all
  next
end

config log syslogd setting
  set status enable
  set server "192.168.10.10"
  set mode udp
  set port 514
  set interface-select-method specify
  set interface "port2"
end
```

**Diagnóstico:** el paquete sí llegaba a la red, el fallo estaba en Wazuh.

```bash
sudo tcpdump -i ens37 -n -A udp port 514 -c 5
```

![Syslog UDP 514 capturado con tcpdump (captura parcial)](evidencias/10-syslog-fortigate.png)

**Causa raíz:** el bloque `<remote>` no tenía la etiqueta de apertura (XML inválido, ignorado en silencio). Versión correcta en `wazuh_manager.conf`:

```xml
<remote>
  <connection>syslog</connection>
  <port>514</port>
  <protocol>udp</protocol>
  <allowed-ips>192.168.10.0/24</allowed-ips>
</remote>
```

```bash
docker compose restart wazuh.manager
docker exec single-node-wazuh.manager-1 grep -A5 "connection>syslog" /var/ossec/etc/ossec.conf
```

---

## 7. Reglas Suricata propias (objetivo 2)

Archivo `rules/local.rules`:

![local.rules](evidencias/14-local-rules.png)

| # | Mensaje | MITRE | SID |
|---|---|---|---|
| 1 | LAB RECON Escaneo de puertos SYN | T1046 | 9000001 |
| 2 | LAB LATERAL Ráfaga de conexiones SMB | T1021.002 | 9000002 |
| 3 | LAB C2 Beacon HTTP periódico | T1071.001 | 9000003 |
| 4 | LAB C2 Consulta DNS sospechosa | T1071.004 | 9000004 |
| 5 | LAB RECON User-Agent de herramienta ofensiva | T1595.002 | 9000005 |

```
drop tcp any any -> $HOME_NET any (msg:"LAB RECON Escaneo de puertos SYN"; flow:stateless; flags:S; threshold:type both, track by_src, count 25, seconds 10; classtype:network-scan; sid:9000001; rev:3; metadata:mitre_tactic_id TA0043, mitre_technique_id T1046;)

alert tcp any any -> $HOME_NET 445 (msg:"LAB LATERAL Rafaga de conexiones SMB"; flow:stateless,to_server; flags:S; threshold:type both, track by_src, count 5, seconds 60; classtype:bad-unknown; sid:9000002; rev:2; metadata:mitre_tactic_id TA0008, mitre_technique_id T1021.002;)

alert http $HOME_NET any -> any any (msg:"LAB C2 Beacon HTTP periodico"; flow:established,to_server; http.host; content:"atlantico-fantasma.test"; nocase; threshold:type both, track by_src, count 4, seconds 300; classtype:trojan-activity; sid:9000003; rev:3; metadata:mitre_tactic_id TA0011, mitre_technique_id T1071.001;)

alert dns $HOME_NET any -> any any (msg:"LAB C2 Consulta DNS sospechosa"; dns.query; content:"atlantico-fantasma.test"; nocase; classtype:bad-unknown; sid:9000004; rev:2; metadata:mitre_tactic_id TA0011, mitre_technique_id T1071.004;)

alert http any any -> $HOME_NET any (msg:"LAB RECON User-Agent de herramienta ofensiva"; flow:established,to_server; http.user_agent; pcre:"/(nmap scripting engine|sqlmap|nikto|masscan|gobuster|dirbuster|wpscan|hydra)/i"; classtype:attempted-recon; sid:9000005; rev:2; metadata:mitre_tactic_id TA0043, mitre_technique_id T1595.002;)
```

> La regla 1 se muestra ya en `drop` (sección 9). El archivo `rules/local.rules` del repositorio es la versión vigente; verifica los umbrales con `grep -a 'sid:900000[12]' rules/local.rules`.

```bash
grep -c "^alert\|^drop" ~/SOC/suricata-docker/rules/local.rules      # 5
docker exec suricata-ids suricata -T -c /etc/suricata/suricata.yaml  # successfully loaded
```

## 8. Pruebas de validación

Contra los VIP del FortiGate, nunca contra su IP de administración. Las reglas 3 y 4 son tráfico saliente, por eso se generan desde WIN-SRV22.

**Kali:**

```bash
date -u                                                        # T0
sudo nmap -sS -Pn -p 1-1000 <VIP_UBUNTU>                       # regla 1
for i in $(seq 1 40); do nc -zvn -w1 <VIP_WINSRV> 445; done    # regla 2
sudo nmap -p 445 <VIP_WINSRV>
smbclient -L //<VIP_WINSRV> -N
curl -A "sqlmap/1.5" http://<VIP_UBUNTU>:8080/                 # regla 5
```

Resultado esperado: alerta «LAB RECON Escaneo de puertos SYN» (SID 9000001) en `eve.json`; en modo IPS, con `"action":"blocked"`. Para la regla 5, alerta «LAB RECON User-Agent de herramienta ofensiva».

**WIN-SRV22 (PowerShell):**

```powershell
# Regla 4: la regla evalúa la consulta, no la respuesta; que no haya respuesta es esperado
1..10 | % { nslookup atlantico-fantasma.test 192.168.10.10; Start-Sleep 2 }

# Regla 3: beacon cada 60 s (curl.exe garantiza el encabezado Host)
while ($true) {
  Write-Host (Get-Date).ToUniversalTime().ToString("HH:mm:ss") "beacon"
  curl.exe -s -H "Host: atlantico-fantasma.test" http://<IP_KALI>/ | Out-Null
  Start-Sleep 60
}
```

Resultado esperado: la regla 4 (DNS) alerta con la primera consulta, aunque no haya respuesta. La regla 3 (beacon) alerta a la 4.ª petición, unos 180 s después de la primera, por su umbral `count 4, seconds 300`.

**Resultado: las cinco firmas alertaron en `eve.json`.**

```bash
grep -ao '"signature":"LAB[^"]*"' ~/SOC/suricata-docker/logs/eve.json | sort | uniq -c
```

![Las 5 firmas LAB en eve.json](evidencias/17-eve-5-firmas-lab.png)

| Regla | Origen → destino | Resultado |
|---|---|---|
| 1 SYN | Kali → Ubuntu | Alerta (en IPS: `blocked`) |
| 2 SMB | Kali → WIN-SRV22 | Alerta; 42 SYN al 445 en el PCAP |
| 3 Beacon | WIN-SRV22 → Kali | Alerta a la 4.ª petición (~180 s) |
| 4 DNS | WIN-SRV22 → Ubuntu | Alerta con la 1.ª consulta |
| 5 User-Agent | Kali → Ubuntu | Alerta |

---

## 9. Modo IPS con NFQUEUE (objetivo 4)

El compose ya definía `SURICATA_MODE=ips`, pero el proceso seguía en `-i ens37` (IDS) por un `entrypoint.sh` antiguo. Se corrigió: si `SURICATA_MODE=ips` arranca con `suricata -q ${SURICATA_NFQ:-0}`; si no, con `-i $IFACE`.

```bash
cd ~/SOC/suricata-docker
docker compose build --no-cache suricata && docker compose up -d --force-recreate
docker top suricata-ids | grep -i suricata          # debe mostrar -q 0
docker logs suricata-ids 2>&1 | grep -i "modo IPS"

# Desvío a la cola 0 (--queue-bypass evita perder la red si el contenedor cae; SSH excluido)
sudo iptables -I INPUT 1 -p tcp --dport 22 -j ACCEPT
sudo iptables -A INPUT  -j NFQUEUE --queue-num 0 --queue-bypass
sudo iptables -A OUTPUT -j NFQUEUE --queue-num 0 --queue-bypass
sudo iptables -L -n -v | grep NFQUEUE

# Regla 1: alert -> drop
sed -i 's/^alert tcp any any -> \$HOME_NET any (msg:"LAB RECON Escaneo/drop tcp any any -> $HOME_NET any (msg:"LAB RECON Escaneo/' rules/local.rules
grep -a "^drop" rules/local.rules | cut -c1-120
docker exec suricata-ids suricata -T -c /etc/suricata/suricata.yaml -v
docker compose restart suricata
```

![Suricata con -q 0, NFQUEUE y log de modo IPS](evidencias/22-ips-nfqueue-activo.png)
![Regla 1 en drop](evidencias/23-regla-drop.png)

**Evidencia de bloqueo:** alertas `"action":"blocked"` de Kali (`192.168.198.154`) hacia `192.168.10.10`, SID 9000001, T1046, 3-dic-2026 a las 13:26 UTC (puertos 601, 189 y 26).

```bash
tr -d '\0' < logs/eve.json | grep -a '"action":"blocked"' | tail -n 3
```

![Alertas blocked en eve.json](evidencias/21-eve-blocked.png)

Detalle de hora, IP de origen y puerto de destino de cada bloqueo:

![Detalle de los bloqueos](evidencias/26-eve-blocked-detalle.png)

**Limitaciones:**

- La Ubuntu no es gateway: el `drop` protege el tráfico dirigido a ella, no a WIN-SRV22. Proteger al Windows exige bloquear en el FortiGate o poner la Ubuntu en línea con un bridge.
- Con `-q 0` Suricata deja de capturar por `ens37`: las reglas 2 a 5 alertan solo en modo IDS.
- Por el `threshold`, los primeros SYN hasta cumplir el conteo sí pasan.
- Las reglas de `iptables` no persisten tras reiniciar.

## 10. Análisis PCAP y línea de tiempo (objetivo 5)

```bash
# Captura en UBU-SOC antes del ataque (-Z root evita "Permission denied")
sudo tcpdump -i ens37 -n -s 0 -Z root -w ~/SOC/pcap/incidente.pcap -C 100 -W 3 \
  'host <IP_KALI> or host 192.168.10.20 or host 192.168.10.10'

# AppArmor bloquea tshark en el home: copiar a /tmp; TZ=UTC fuerza hora UTC
sudo chown ubuntu-soc:ubuntu-soc ~/SOC/pcap/incidente.pcap
cp ~/SOC/pcap/incidente.pcap /tmp/incidente.pcap
TZ=UTC tshark -r /tmp/incidente.pcap -t ud -Y 'ip.src==<IP_KALI> && tcp.flags.syn==1 && tcp.flags.ack==0' \
  -T fields -e frame.time -e ip.src -e ip.dst | sed -n '1p;$p'
tshark -r /tmp/incidente.pcap -q -z conv,ip
```

| Fase | Filtro Wireshark |
|---|---|
| Escaneo SYN | `ip.src==<IP_KALI> && tcp.flags.syn==1 && tcp.flags.ack==0` |
| SMB | `ip.dst==192.168.10.20 && tcp.dstport==445 && tcp.flags.syn==1` |
| DNS | `dns.qry.name contains "atlantico"` |
| Beacon | `http.host contains "atlantico"` |
| User-Agent | `http.user_agent contains "sqlmap"` |
| Corte IPS | `ip.src==192.168.10.10 && tcp.flags.reset==1` |

El escaneo tiene puerto de origen fijo (48032), `Win=1024` y puertos destino aleatorios: firma típica de `nmap -sS`. En modo IDS la Ubuntu responde `[RST, ACK]` a los puertos cerrados.

Para reproducirlo en Wireshark, aplica los filtros de la tabla anterior al PCAP copiado a `/tmp`. Debe verse el primer SYN a las 10:12:18.299541 y el último a las 10:12:24.743312 (≈ 6,44 s), y, en modo IDS, los `[RST, ACK]` de la Ubuntu hacia Kali.

**Línea de tiempo (3-dic-2026, UTC):**

| Hora UTC | Fuente | Evento |
|---|---|---|
| 10:12:18.299 | PCAP | Primer SYN del escaneo |
| 10:12:18.381 | Suricata | Alerta escaneo SYN |
| 10:12:20.670 | PCAP | Primer SYN al 445 |
| 10:12:24.515 | Suricata | Alerta ráfaga SMB |
| 10:12:24.744 | PCAP | Petición con User-Agent sqlmap |
| 10:12:25.016 | Suricata | Alerta User-Agent |
| 10:39:19.198 | PCAP / Suricata | Consulta DNS sospechosa |
| 10:40:35.029 | PCAP | Primer beacon HTTP |
| 10:43:35.139 | Suricata | Alerta beacon (4.ª petición) |
| 13:26:16 – 13:26:38 | Suricata (IPS) | Alertas `blocked` del escaneo |

## 11. MTTD y MTTR

**MTTD** = T_alerta − T0 (primer paquete malicioso) · **MTTR** = T_contención − T_alerta (hasta la contención, no hasta la recuperación total).

```bash
# T1: primera alerta por regla (cambiar el SID 9000001..9000005)
tr -d '\0' < logs/eve.json | grep -a '"signature_id":9000001' | head -n 1 | grep -o '"timestamp":"[^"]*"'

# T2: primer bloqueo de la ronda IPS
tr -d '\0' < logs/eve.json | grep -a '"action":"blocked"' | head -n 1 | grep -o '"timestamp":"[^"]*"'
```

Normalizar todo a UTC antes de restar (tshark del host muestra -0500; el FortiGate usa `tz=-0800`).

| Fase | Técnica | T0 | T_alerta | MTTD (IDS) |
|---|---|---|---|---|
| Escaneo SYN | T1046 | 10:12:18.299541 | 10:12:18.381591 | 0,082 s |
| SMB | T1021.002 | 10:12:20.670661 | 10:12:24.515961 | 3,845 s |
| User-Agent | T1595.002 | 10:12:24.744561 | 10:12:25.016463 | 0,272 s |
| DNS | T1071.004 | 10:39:19.198850 | 10:39:19.198857 | < 1 ms |
| Beacon | T1071.001 | 10:40:35.029605 | 10:43:35.139233 | 180,110 s |

- Mediana 0,272 s. La media (36,86 s) la domina el beacon, por eso se reporta **por fase**.
- El beacon tarda ~3 min por diseño: el umbral `count 4, seconds 300` detecta por periodicidad (compromiso entre rapidez y falsos positivos).
- El MTTD de DNS es casi cero porque tcpdump y Suricata ven el mismo paquete.
- Cada valor es una medición única.
- **MTTR en modo IPS:** no medido en esta entrega; con `drop` en línea se espera ≈ 0 s, pero debe medirse con una captura `ips.pcap`.

---

## 12. Problemas y lecciones

- **Wazuh ignoraba el syslog:** bloque `<remote>` sin etiqueta de apertura. `tcpdump` descartó la red como causa (sección 6).
- **Manager de Wazuh en bucle de reinicio** por el volumen `multigroups` corrupto. Se borró solo ese volumen; nunca `prune -a`:

```bash
cd ~/SOC/wazuh-manager/repo/single-node
docker compose down
docker volume rm single-node_wazuh_var_multigroups
docker compose up -d
```

- **Disco lleno:** dejó `eve.json` con bytes nulos y `suricata.yaml` vacío.

```bash
tr -d '\0' < logs/eve.json | grep -a '...'            # leer eve.json con bytes nulos
cp config/suricata.yaml.bak config/suricata.yaml      # restaurar configuración
```

- **Ruido «SURICATA Ethertype unknown»:** alerta genérica del motor (serie 2xxxxxx), no de las reglas propias. Se filtra en Wazuh y se aíslan las reglas propias con:

```bash
grep -E '"signature_id":900000[1-5]' logs/eve.json | tail -n 10
```

- **Archivos `.swp` de nano** («Bad lock file is ignored»): `rm rules/.local.rules.swp config/.suricata.yaml.swp`.
- **Zonas horarias:** Suricata en UTC, tshark del host en -0500, FortiGate en -0800.
- **tcpdump en modo IPS** captura antes de NFQUEUE: los SYN bloqueados siguen apareciendo; la prueba del bloqueo es la ausencia de `[RST, ACK]` de la Ubuntu.

## 13. Limitaciones y trabajo futuro

**Limitaciones conocidas**

- El IPS protege el tráfico dirigido a la Ubuntu, no a WIN-SRV22, porque la Ubuntu no es el gateway.
- Con `-q 0`, las reglas 2 a 5 alertan solo en modo IDS.
- La configuración final carga solo `local.rules`; ET Open está desactivado para reducir el ruido.
- Las reglas de `iptables` y el modo promiscuo de `ens37` no persisten tras reiniciar.
- Los MTTD son mediciones únicas: una ronda por fase, sin repeticiones.
- El contenedor no declara la capability `NET_BROADCAST` (el bloqueo funciona sin ella).

**Trabajo futuro**

- [ ] Medir MTTD y MTTR en modo IPS con `ips.pcap` (idealmente 3 rondas)
- [ ] Proteger WIN-SRV22: bloqueo de Kali en el FortiGate o respuesta activa de Wazuh en el agente de Windows
- [ ] Persistir `iptables` (`sudo apt install -y iptables-persistent && sudo netfilter-persistent save`) y el modo promiscuo (servicio systemd)
- [ ] Confirmar en Wazuh las 5 alertas LAB y la sesión de Kali en los logs del FortiGate
- [ ] Alcance de excelencia: DMZ con la tercera política del FortiGate y tablero de tráfico

## 14. Estructura del repositorio

```
.
├── README.md             # guía de uso del proyecto
├── INFORME.md            # este informe
├── Dockerfile            # imagen local/suricata:ubuntu2604
├── docker-compose.yml    # servicio suricata-ids
├── entrypoint.sh         # modo IDS (-i) o IPS (-q) según SURICATA_MODE
├── config/               # suricata.yaml y configuración
├── rules/                # local.rules (reglas propias)
└── evidencias/           # capturas de pantalla
```

Los certificados de Wazuh, `eve.json`, `suricata.rules` y los PCAP no se publican.

## 15. Comparativa IDS vs IPS

| Aspecto | Modo IDS | Modo IPS |
|---|---|---|
| Arranque de Suricata | `suricata -i ens37` | `suricata -q 0` (NFQUEUE) |
| Acción de las reglas | Solo `alert` | `alert` y `drop` |
| Regla 1 (escaneo SYN) | Alerta | **Bloquea** (`"action":"blocked"`) |
| Reglas 2 a 5 | Alertan | Solo alertan en modo IDS |
| Captura por la interfaz | Sí | No: solo ve lo que pasa por la cola |
| Riesgo operativo | Bajo | Si el contenedor cae sin `--queue-bypass`, se pierde la red |
| Persistencia | Servicio Docker | Las reglas de `iptables` se pierden al reiniciar |

## 16. Conclusiones y recomendaciones

**Conclusiones**

1. Suricata con ET Open y cinco reglas propias detecta las tres etapas de la intrusión simulada: reconocimiento, movimiento lateral y comando y control.
2. Wazuh centraliza las alertas de Suricata, el syslog del FortiGate y los eventos de WIN-SRV22, lo que permite hacer threat hunting desde un solo panel [2].
3. El modo IPS bloqueó el escaneo SYN de Kali (SID 9000001, T1046), pero solo protege el tráfico dirigido a la Ubuntu, porque no es el gateway.

**Recomendaciones**

- [ ] Medir MTTD y MTTR en modo IPS con tres rondas.
- [ ] Bloquear en el FortiGate o poner Suricata en línea con un bridge para proteger a WIN-SRV22.
- [ ] Persistir las reglas de `iptables` y el modo promiscuo de `ens37`.
- [ ] Ajustar los `threshold` al tráfico real antes de llevarlo a producción.

## Referencias

1. Suricata, documentación oficial: <https://suricata.io/>
2. Wazuh, documentación oficial: <https://documentation.wazuh.com/>
3. Emerging Threats Open, conjunto de reglas: <https://rules.emergingthreats.net/>
4. MITRE ATT&CK, base de conocimiento de tácticas y técnicas: <https://attack.mitre.org/>
