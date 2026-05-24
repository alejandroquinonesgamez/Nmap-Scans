# Escaneo y evasión de firewalls con Nmap

**Autor:** Alejandro Quiñones Gámez  
**Asignatura:** Hacking Ético  
**Curso:** Curso de Especialización en Ciberseguridad en Tecnologías de la Información

---

## Introducción

En la presente práctica se aborda el uso de Nmap como herramienta de reconocimiento de red y su interacción con un cortafuegos basado en iptables. El objetivo consiste en distinguir los distintos modos de escaneo que ofrece Nmap, comprender cómo un firewall puede filtrar los paquetes asociados a cada técnica y, en consecuencia, aplicar métodos de evasión cuando las reglas de filtrado lo permiten.

El trabajo se realiza sobre el laboratorio de ciberseguridad **Cyberlab-v1**, empleando una máquina **Kali Linux** como sistema atacante y un **Ubuntu Server** configurado como router y firewall. Como referencia metodológica se siguen los artículos *Understanding Guide to Nmap Firewall Scan* (Part 1 y Part 2) de Hacking Articles. El objetivo escaneado de forma recurrente es la dirección **10.0.1.254**, concentrándose en los puertos **22/tcp** (SSH) y **80/tcp** (HTTP). Las reglas del firewall se gestionan mediante el script `/etc/script-iptables-cyberlab.sh` en el equipo que actúa como router.

---

## Preparación del entorno de laboratorio

Antes de abordar los ejercicios propiamente dichos, se despliega y verifica la topología del laboratorio virtual.

### Configuración de redes virtuales

Se definen en VMware Workstation dos redes personalizadas: **cyberlab-net-1** (tipo NAT, subred 10.0.1.0/24, con DHCP habilitado) y **cyberlab-net-2** (solo host, subred 10.0.2.0/24, sin DHCP automático). Esta separación permite simular una zona externa o DMZ y una red interna aislada.

![Configuración de redes virtuales cyberlab-net-1 y cyberlab-net-2](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/00%20-%20Net%20Config.png)

### Configuración de las máquinas virtuales

A continuación se configuran las interfaces de red del router Ubuntu, de Kali Linux y del servidor interno Q4OS, asignando direcciones estáticas coherentes con cada subred.

![Configuración de red del router Ubuntu](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/01%20-%20Router%20Config.png)

![Configuración de red de Kali Linux](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/02%20-%20Kali%20Config.png)

![Configuración de red del servidor Q4OS](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/03%20-%20Q4os%20Config.png)

### Verificación de conectividad

Se comprueba que las máquinas alcanzan correctamente los destinos previstos en cada segmento de red, validando el encaminamiento a través del router.

![Prueba de conectividad desde Q4OS](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/04%20-%20Q4os%20Test.png)

![Plan de direccionamiento del laboratorio](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/05%20-%20Plan.png)

![Prueba de conectividad desde el router](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/05%20-%20Router%20Test.png)

![Prueba de conectividad desde Kali](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/06%20-%20Kali%20Test.png)

### Servicios en el servidor interno

En el host interno (10.0.2.5) se habilita el servicio SSH y se instala Apache2, de modo que existan servicios escuchando en los puertos 22 y 80 accesibles mediante las reglas NAT del router.

![Habilitación del servicio SSH](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/07%20-%20Enabling%20ssh.png)

![Instalación de Apache2](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/08%20-%20Installing%20apache2.png)

### Script base de iptables

En el router se crea el script `/etc/script-iptables-cyberlab.sh`, que habilita el reenvío IP, configura MASQUERADE para la red 10.0.2.0/24 y establece reglas DNAT para redirigir el puerto 2022 hacia el SSH interno (10.0.2.5:22) y el puerto 8888 hacia el HTTP interno (10.0.2.5:80).

```bash
#!/bin/bash
sysctl -w net.ipv4.ip_forward=1
iptables -t nat -F
iptables -t nat -A POSTROUTING -s 10.0.2.0/24 -j MASQUERADE
iptables -t nat -A PREROUTING -p tcp --dport 2022 -j DNAT --to-destination 10.0.2.5:22
iptables -t nat -A PREROUTING -p tcp --dport 8888 -j DNAT --to-destination 10.0.2.5:80
```

![Script base de iptables en el router](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/09%20-%20iptables%20Script.png)

---

## Ejercicio 1. Escaneo y bloqueo de TCP Scan

### Objetivo

Comprobar el comportamiento de un escaneo TCP connect (`-sT`) sobre el firewall y, posteriormente, aplicar una regla iptables que impida obtener información útil mediante esta técnica.

### Procedimiento

**Paso 1.** Desde Kali Linux se ejecuta un escaneo TCP connect contra el objetivo, limitado a los puertos 22 y 80:

```bash
nmap -p22,80 -sT 10.0.1.254
```

Los resultados muestran ambos puertos en estado **open**, identificando los servicios ssh y http. El host responde con latencia mínima y se detecta la dirección MAC de una máquina virtual VMware.

![Escaneo TCP connect antes de aplicar reglas de bloqueo](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/10%20-%20Ejercicio%201%20-%20Nmap%20preFirewall%20rules.png)

**Paso 2.** En el router se incorpora al script una regla que rechaza los paquetes TCP con el flag SYN activo (mecanismo habitual para bloquear intentos de conexión y escaneos basados en handshake completo o parcial) y se ejecuta el script con privilegios de administrador:

```bash
sudo /etc/script-iptables-cyberlab.sh
```

La salida confirma la activación del reenvío IP (`net.ipv4.ip_forward = 1`).

![Aplicación del script de reglas iptables](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/11%20-%20Apllying%20Firewall%20Rules.png)

**Paso 3.** Se repite el mismo escaneo TCP connect desde Kali.

![Escaneo TCP connect con reglas de firewall aplicadas](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/12%20-%20Ejercicio%201%20-%20Nmap%20Firewall%20rules%20apllied.png)

### Resultados y análisis

Tras aplicar las reglas, los puertos 22 y 80 aparecen en estado **filtered**. Ello indica que el cortafuegos intercepta o descarta las sondas antes de que Nmap pueda completar la conexión TCP, impidiendo determinar con certeza si los puertos están abiertos. Se cumple así el objetivo de bloquear el escaneo de tipo TCP connect.

---

## Ejercicio 2. Bypass del bloqueo de paquetes SYN del firewall

### Objetivo

Verificar que el bloqueo de paquetes SYN impide los escaneos convencionales y comprobar si los escaneos alternativos FIN, Null y Xmas permiten obtener información sobre los puertos abiertos. Conforme al enunciado, el análisis se complementa con capturas de tráfico en Wireshark que permiten correlacionar el comportamiento de Nmap con los flags TCP realmente transmitidos.

### Procedimiento

**Paso 1.** Se configura explícitamente en el script la regla de bloqueo SYN:

```bash
iptables -I INPUT -p tcp --tcp-flags ALL SYN -j REJECT --reject-with tcp-reset
```

![Regla iptables de bloqueo de paquetes SYN](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/20%20-%20Firewall%20SYN%20Blocked%20Rule.png)

Tras aplicar el script, se ejecuta de nuevo el escaneo TCP connect.

```bash
nmap -p22,80 -sT 10.0.1.254
```

Los puertos se reportan como **closed**, consecuencia del rechazo activo con reset TCP.

![Escaneo TCP connect bloqueado por la regla SYN](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/21%20-%20Nmap%20Blocked.png)

**Paso 2.** Se prueba el escaneo SYN (stealth) con la opción `-sS`. El resultado es igualmente negativo respecto a la identificación de puertos abiertos.

![Escaneo SYN stealth bloqueado](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/22%20-%20Nmap%20Blocked%20sS.png)

**Paso 3.** Se ejecutan los escaneos Xmas, Null y FIN, analizando en cada caso el resultado de Nmap y el tráfico capturado en Wireshark (filtro `ip.addr == 10.0.1.7`, origen Kali hacia el objetivo 10.0.1.254).

#### Paso 3a. Escaneo Xmas (`-sX`)

```bash
nmap -p22,80 -sX 10.0.1.254
```

Nmap reporta los puertos 22 y 80 como **open|filtered**.

![Escaneo Xmas con bypass parcial del filtro SYN](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/23%20-%20Nmap%20sX.png)

En Wireshark se observan paquetes TCP desde 10.0.1.7 hacia 10.0.1.254 con los flags **FIN, PSH y URG** activos simultáneamente (valor `0x029`), característicos del escaneo Xmas. La regla iptables del paso 1 solo actúa sobre paquetes con flag SYN, por lo que estas sondas no son interceptadas por dicha regla.

![Tráfico Xmas hacia puerto 22 en Wireshark](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/23%20-%20Wireshark%20p22%20Nmap%20sX.png)

![Tráfico Xmas hacia puerto 80 en Wireshark](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/23%20-%20Wireshark%20p80%20Nmap%20sX.png)

#### Paso 3b. Escaneo Null (`-sN`)

```bash
nmap -p22,80 -sN 10.0.1.254
```

El resultado en Nmap es análogo: ambos puertos aparecen como **open|filtered**.

![Escaneo Null con bypass parcial del filtro SYN](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/24%20-%20Nmap%20sN.png)

Wireshark muestra paquetes TCP hacia los puertos 22 y 80 sin ningún flag activo (`0x000`, columna Info `[<None>]`). Al no contener el bit SYN, estos segmentos tampoco coinciden con la regla de bloqueo configurada.

![Tráfico Null hacia puerto 22 en Wireshark](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/24%20-%20Wireshark%20p22%20Nmap%20sN.png)

![Tráfico Null hacia puerto 80 en Wireshark](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/24%20-%20Wireshark%20p80%20Nmap%20sN.png)

#### Paso 3c. Escaneo FIN (`-sF`)

```bash
nmap -p22,80 -sF 10.0.1.254
```

Nmap vuelve a indicar **open|filtered** en los puertos analizados.

![Escaneo FIN con bypass parcial del filtro SYN](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/25%20-%20Nmap%20sF.png)

En la captura de Wireshark se identifican paquetes con **únicamente el flag FIN** (`0x001`) dirigidos a los puertos 22 y 80, con longitud IP de 40 bytes. De nuevo, la ausencia del flag SYN explica que el firewall no aplique la regla de rechazo del paso 1.

![Tráfico FIN hacia puerto 22 en Wireshark](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/25%20-%20Wireshark%20p22%20sF.png)

![Tráfico FIN hacia puerto 80 en Wireshark](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/25%20-%20Wireshark%20sF%20p80.png)

### Resultados y análisis

Los escaneos `-sT` y `-sS` envían paquetes con flag SYN y quedan bloqueados por la regla iptables, que responde con reset TCP; Nmap interpreta los puertos como **closed**. Los escaneos Xmas, Null y FIN generan sondas sin SYN —combinaciones FIN+PSH+URG, sin flags o solo FIN—, tal como confirman las capturas de Wireshark; al no coincidir con `--tcp-flags ALL SYN`, evaden el filtro y Nmap reporta **open|filtered**, indicio de que no recibe un RST claro que permita descartar un puerto abierto.

La dirección de origen **10.0.1.7** visible en Wireshark corresponde a la máquina atacante Kali en el momento de la captura (la IP puede variar respecto a fases anteriores del laboratorio, por ejemplo 10.0.1.6, según la configuración de red vigente). En conjunto, la evidencia de Nmap y Wireshark demuestra que un filtro centrado exclusivamente en paquetes SYN es insuficiente frente a técnicas de escaneo alternativas, tal como se abordará en el ejercicio 3 con reglas adicionales por flags.

```mermaid
flowchart TB
  subgraph blocked [Bloqueados]
    sT["-sT / -sS con SYN"]
    rule["Regla iptables SYN"]
  end
  subgraph bypass [Evaden filtro SYN]
    sX["-sX FIN+PSH+URG"]
    sN["-sN sin flags"]
    sF["-sF solo FIN"]
  end
  rule -->|"rechaza SYN"| sT
  rule -.->|"no aplica"| sX
  rule -.->|"no aplica"| sN
  rule -.->|"no aplica"| sF
  sX --> nmap1["open|filtered"]
  sN --> nmap1
  sF --> nmap1
```

---

## Ejercicio 3. Bloqueo de paquetes FIN, NULL y XMAS

### Objetivo

Extender las reglas del firewall para bloquear los escaneos que aún revelan información tras el ejercicio anterior y verificar el efecto de cada regla de forma incremental.

### Procedimiento

**Paso 1.** Se añade la regla de bloqueo de paquetes FIN y se aplica el script:

```bash
iptables -I INPUT -p tcp --tcp-flags ALL FIN -j REJECT --reject-with tcp-reset
```

![Regla iptables de bloqueo de paquetes FIN](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/30%20-%20Firewall%20FIN%20Blocked%20Rule.png)

Se repiten los tres escaneos alternativos. El escaneo FIN pasa a reportar puertos **closed**, mientras que Null y Xmas mantienen **open|filtered**.

![Comprobación de escaneos tras bloquear FIN](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/31%20-%20Nmap%20Scans.png)

**Paso 2.** Se incorporan las reglas para bloquear escaneos Xmas (flags FIN, PSH y URG) y Null (sin flags):

```bash
iptables -I INPUT -p tcp --tcp-flags ALL FIN,PSH,URG -j REJECT --reject-with tcp-reset
iptables -I INPUT -p tcp --tcp-flags ALL NONE -j REJECT --reject-with tcp-reset
```

![Reglas completas de bloqueo FIN, Xmas y Null](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/32%20-%20Firewall%20All%20Blocked%20Rule.png)

**Paso 3.** Se verifican los escaneos Null y Xmas.

![Escaneo Null bloqueado](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/33%20-%20sN%20Blocked.png)

![Escaneo Xmas bloqueado](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/34%20-%20sX%20Blocked.png)

### Resultados y análisis

Con el conjunto completo de reglas por flags TCP, los tres tipos de escaneo alternativo devuelven puertos **closed** o dejan de ofrecer indicios fiables de servicios abiertos. El cortafuegos cubre así las técnicas de evasión basadas en combinaciones de flags no estándar previstas en el ejercicio 2.

---

## Ejercicio 4. Bloqueo por tamaño del paquete y bypass con Stealth Scan

### Objetivo

Sustituir el filtrado por flags por un filtrado basado en la longitud del paquete, partiendo de una configuración limpia de reglas, y comprobar si un escaneo SYN stealth evade la restricción.

### Procedimiento

**Paso 1.** Se eliminan las reglas anteriores de la cadena INPUT y se deja únicamente el bloqueo de paquetes TCP de 60 bytes de longitud:

```bash
sudo iptables -F INPUT
sudo /etc/script-iptables-cyberlab.sh
```

```bash
iptables -I INPUT -p tcp -m length --length 60 -j REJECT --reject-with tcp-reset
```

![Comprobación y reinicio de reglas del firewall](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/41%20-%20Reseting%20Firewall.png)

![Regla de bloqueo por longitud de 60 bytes](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/40%20-%20Firewall%2060bytes%20Blocked.png)

**Paso 2.** Se ejecuta un escaneo SYN stealth desde Kali (requiere privilegios para envío de paquetes en bruto):

```bash
nmap -p22,80 -sS 10.0.1.254
```

Los puertos 22 y 80 se identifican como **open**.

![Escaneo SYN stealth con puertos abiertos](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/42%20-%20Nmap%20sS%20Open.png)

**Paso 3.** Se repite el escaneo TCP connect.

```bash
nmap -p22,80 -sT 10.0.1.254
```

Los puertos aparecen **closed**, dado que los paquetes de 60 bytes asociados a este tipo de escaneo son rechazados.

![Escaneo TCP connect bloqueado por filtro de tamaño](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/43%20-%20Nmap%20sT%20Closed.png)

### Resultados y análisis

El filtrado por longitud de paquete afecta de forma distinta a cada modo de escaneo: el TCP connect queda bloqueado, pero el SYN stealth utiliza paquetes de tamaño distinto y consigue evadir la regla, demostrando que el criterio de filtrado debe alinearse con las características reales de cada técnica de sondeo.

---

## Ejercicio 5. Fragment Scan y bypass de filtro de tamaño de paquetes

### Objetivo

Ampliar el bloqueo a varias longitudes típicas de los escaneos de Nmap, evaluar la fragmentación y la opción `--data-length` como métodos de evasión, y contrastar un filtro por rango de tamaños.

### Procedimiento

**Paso 1.** Se configuran reglas que rechazan paquetes TCP de 60, 44 y 40 bytes, correspondientes a distintos tipos de escaneo.

```bash
iptables -I INPUT -p tcp -m length --length 60 -j REJECT --reject-with tcp-reset
iptables -I INPUT -p tcp -m length --length 44 -j REJECT --reject-with tcp-reset
iptables -I INPUT -p tcp -m length --length 40 -j REJECT --reject-with tcp-reset
```

![Reglas de bloqueo por longitudes 60, 44 y 40 bytes](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/50%20-%20Reglas%20Firewall.png)

**Paso 2.** Se ejecutan escaneos estándar (SYN, TCP connect, Null, FIN y Xmas) sin técnicas de evasión. Todos reportan puertos **closed**.

![Escaneo SYN bloqueado por longitud](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/51%20-%20ss%20Closed.png)

![Escaneo SYN con fragmentación bloqueado](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/51%20-%20f%20sS%20Closed.png)

![Escaneo TCP connect bloqueado](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/52%20-%20sT%20Closed.png)

![Escaneo TCP connect fragmentado bloqueado](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/52%20-%20f%20sT%20Closed.png)

![Escaneo Null bloqueado](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/53%20-%20sN%20Closed.png)

![Escaneo Null fragmentado bloqueado](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/53%20-%20f%20sN%20Closed.png)

![Escaneo FIN bloqueado](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/54%20-%20sF%20Closed.png)

![Escaneo FIN fragmentado bloqueado](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/54%20-%20f%20sF%20Closed.png)

![Escaneo Xmas bloqueado](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/55%20-%20sX%20Closed.png)

![Escaneo Xmas fragmentado bloqueado](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/55%20-%20f%20sX%20Closed.png)

**Paso 3.** Se prueba la evasión mediante `--data-length`, añadiendo 50 bytes de datos aleatorios a las sondas:

```bash
nmap -p22,80 --data-length 50 10.0.1.254
```

Los puertos vuelven a mostrarse **open**.

![Bypass con data-length de 50 bytes](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/56%20-%20data%20length.png)

**Paso 4.** Se sustituyen las reglas puntuales por un filtro de rango que rechaza paquetes entre 1 y 100 bytes:

```bash
iptables -I INPUT -p tcp -m length --length 1:100 -j REJECT --reject-with tcp-reset
```

![Regla de bloqueo por rango 1-100 bytes](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/57%20-%20Firewall%20Block%20Range.png)

![Verificación de reglas activas en INPUT](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/58%20-%20Check%20rules.png)

**Paso 5.** Se comprueba que un `--data-length` moderado sigue dentro del rango bloqueado y no produce bypass.

![Escaneo con data-length dentro del rango bloqueado](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/59%20-%20Closed%20Range.png)

**Paso 6.** Se incrementa el padding hasta quedar fuera del rango filtrado:

```bash
nmap -p22,80 --data-length 150 10.0.1.254
```

Los puertos 22 y 80 se detectan nuevamente como **open**.

![Bypass con data-length de 150 bytes fuera del rango](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/59%20-%20Out%20of%20Closed%20Range.png)

### Resultados y análisis

La fragmentación (`-f`) no basta por sí sola para evadir el filtro por longitud en este entorno. En cambio, modificar el tamaño total del paquete con `--data-length` permite sortear reglas basadas en longitudes fijas o en rangos limitados, siempre que el tamaño resultante exceda el umbral configurado en iptables.

---

## Ejercicio 6. Filtrado y bypass de TTL

### Objetivo

Evaluar reglas de filtrado basadas en el campo Time-To-Live (TTL) de los paquetes IP y las técnicas de evasión mediante la opción `--ttl` de Nmap.

### Procedimiento

**Paso 1.** Se limpia la cadena INPUT y se aplica una regla que rechaza paquetes TCP cuyo TTL sea exactamente 64 (valor habitual en Linux):

```bash
iptables -F INPUT
iptables -I INPUT -p tcp -m ttl --ttl-eq 64 -j REJECT --reject-with tcp-reset
```

![Regla de filtrado TTL igual a 64](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/60%20-%20Firewall%20Rule.png)

**Paso 2.** Se ejecutan distintos tipos de escaneo para observar el efecto del filtro.

![Escaneo TCP connect con filtro TTL=64](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/61%20-%20sT.png)

![Varios escaneos con filtro TTL=64](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/62%20-%20All%20opens.png)

**Paso 3.** Se sustituye la regla por otra que filtra paquetes con TTL menor o igual que 64:

```bash
iptables -I INPUT -p tcp -m ttl --ttl-lt 65 -j REJECT --reject-with tcp-reset
```

![Regla de filtrado TTL menor que 65](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/63%20-%20le%2064.png)

Se repiten las pruebas con escaneos SYN, Xmas, Null, FIN y TCP connect.

![Escaneo SYN con filtro TTL lte 64](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/64%20-%20sS.png)

![Escaneo Xmas con filtro TTL lte 64](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/65%20-%20sX.png)

![Escaneo Null con filtro TTL lte 64](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/66%20-%20sN.png)

![Escaneo TCP connect con filtro TTL lte 64](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/67%20-%20sT.png)

![Escaneo FIN con filtro TTL lte 64](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/68%20-%20sF.png)

![Conjunto de escaneos con filtro TTL ampliado](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/69%20-%20All.png)

**Paso 4.** Se realiza el bypass asignando un TTL distinto al filtrado, por ejemplo el valor 128 asociado habitualmente a sistemas Windows:

```bash
nmap -p22,80 -sS --ttl 128 10.0.1.254
```

Los puertos vuelven a reportarse como **open**.

![Bypass del filtro TTL con opción --ttl 128](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/69%20-%20Bypass%20sS.png)

### Resultados y análisis

El filtrado por TTL permite bloquear sondas que emplean valores predecibles según el sistema operativo del escáner. No obstante, Nmap permite fijar manualmente el TTL de salida, de modo que un atacante puede imitar perfiles de otros sistemas y eludir reglas demasiado rígidas basadas únicamente en este campo.

---

## Ejercicio 7. Filtrado por el puerto origen de los paquetes

### Objetivo

Configurar el firewall para aceptar únicamente tráfico TCP procedente de un puerto origen determinado y comprobar la eficacia de la opción `-g` (source port) de Nmap como técnica de evasión.

### Procedimiento

**Paso 1.** Se definen reglas que aceptan conexiones con puerto origen 11111 y rechazan el resto del tráfico TCP entrante:

```bash
iptables -I INPUT -p tcp --sport 11111 -j ACCEPT
iptables -A INPUT -p tcp -j REJECT --reject-with tcp-reset
```

![Reglas de filtrado por puerto origen 11111](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/70%20-%20Firewall.png)

**Paso 2.** Sin especificar puerto origen, se ejecutan los escaneos habituales. Ninguno identifica puertos abiertos de forma fiable.

![Escaneo TCP connect bloqueado por puerto origen](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/71%20-%20sT.png)

![Escaneo SYN bloqueado por puerto origen](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/71%20-%20sS.png)

![Escaneo FIN bloqueado por puerto origen](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/71%20-%20sF.png)

![Escaneo Null bloqueado por puerto origen](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/71%20-%20sN.png)

![Escaneo Xmas bloqueado por puerto origen](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/71%20-%20sX.png)

**Paso 3.** Se repiten los escaneos indicando el puerto origen permitido:

```bash
nmap -p22,80 -sS -g 11111 10.0.1.254
nmap -p22,80 -sX -g 11111 10.0.1.254
nmap -p22,80 -sN -g 11111 10.0.1.254
nmap -p22,80 -sF -g 11111 10.0.1.254
```

El escaneo SYN identifica los puertos como **open**; los demás pueden reportar **open|filtered** según la respuesta del objetivo.

![Bypass con puerto origen 11111 en varios escaneos](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/72%20-%20Bypass.png)

![Detalle del bypass SYN con -g 11111](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/72%20-%20Bypass%20sT.png)

### Resultados y análisis

Filtrar por puerto origen puede ser útil cuando ciertos servicios legítimos (por ejemplo DNS o RPC) utilizan puertos privilegiados conocidos. Sin embargo, si el administrador confía en un único puerto origen, el escáner que replica ese valor con `-g` recupera la capacidad de sondeo, lo que ilustra la debilidad de reglas basadas solo en el puerto de origen sin autenticación adicional.

---

## Ejercicio 8. Filtrado de direcciones MAC y técnicas de MAC spoofing con Nmap

### Objetivo

Restringir el acceso en función de la dirección MAC de origen y evaluar la falsificación de MAC tanto a nivel de interfaz como mediante la opción `--spoof-mac` de Nmap.

### Procedimiento

**Paso 1.** Se configura el firewall para aceptar únicamente tráfico procedente de la MAC autorizada `00:11:22:33:44:55` y rechazar el resto:

```bash
iptables -A INPUT -m mac --mac-source 00:11:22:33:44:55 -j ACCEPT
iptables -A INPUT -p tcp -j REJECT --reject-with tcp-reset
```

![Reglas de filtrado por dirección MAC](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/80%20-%20Firewall%20Rules.png)

**Paso 2.** Sin modificar la MAC de Kali, se ejecutan los distintos escaneos. Los resultados confirman que el filtro impide el reconocimiento efectivo.

![Escaneos bloqueados por filtro MAC](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/81%20-%20sT.png)

![Escaneo SYN bloqueado por filtro MAC](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/81%20-%20sS.png)

![Escaneo FIN bloqueado por filtro MAC](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/81%20-%20sF.png)

![Escaneo Null bloqueado por filtro MAC](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/81%20-%20sN.png)

![Escaneo Xmas bloqueado por filtro MAC](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/81%20-%20sX.png)

**Paso 3.** Se consulta la configuración de red local y se intenta el bypass con la opción de Nmap:

```bash
nmap -sS --spoof-mac 00:11:22:33:44:55 -p22,80 10.0.1.254
```

En el primer intento el host parece no responder, lo que evidencia las limitaciones del spoofing de MAC en topologías donde el tráfico no transita por un segmento L2 compartido de forma que el firewall vea la MAC falsificada.

![Consulta de dirección IP y MAC local](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/82%20-%20ip.png)

![Primer intento de spoofing con --spoof-mac](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/83%20-%20First%20try.png)

**Paso 4.** Se modifica la MAC real de la interfaz `eth0` con `macchanger`, alineándola con la dirección permitida:

```bash
sudo macchanger -m 00:11:22:33:44:55 eth0
```

![Cambio de MAC con macchanger](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/84%20-%20Second%20try.png)

**Paso 5.** Tras el cambio de MAC, se repiten los escaneos. El escaneo TCP connect identifica los puertos abiertos; los escaneos alternativos con `--spoof-mac` muestran estados **open|filtered**.

![Escaneos FIN, Null y Xmas tras falsificar MAC](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/85%20-%20sN,%20sF,%20sX.png)

![Escaneo TCP connect tras cambio de MAC](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/86%20-%20sT.png)

![Comparación de escaneo con y sin MAC autorizada](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/87%20-%20sT%20sin%20mac-spoof.png)

![Escaneo TCP connect sin MAC autorizada](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/88%20-%20sT%20sin%20mac.png)

### Resultados y análisis

El filtrado por MAC es eficaz en un segmento de broadcast local cuando el firewall inspecciona la capa de enlace. La opción `--spoof-mac` de Nmap no siempre basta si los paquetes no salen con la MAC modificada a nivel de interfaz; en ese caso, herramientas como `macchanger` resultan necesarias para que el tráfico sea aceptado por la regla `--mac-source`.

---

## Ejercicio 9. Filtrado de direcciones IP y técnicas de IP spoofing con Nmap

### Objetivo

Aplicar una lista blanca de direcciones IP de origen en iptables, comprobar el bloqueo del tráfico no autorizado y evaluar técnicas de evasión mediante IP spoofing con Nmap (`-S`) y, en su caso, la reconfiguración de la interfaz del atacante.

### Procedimiento

**Paso 1.** Se configura el firewall para aceptar únicamente tráfico TCP procedente de 10.0.1.111:

```bash
iptables -I INPUT -p tcp -s 10.0.1.111 -j ACCEPT
iptables -A INPUT -p tcp -j REJECT --reject-with tcp-reset
```

![Reglas de filtrado por IP de origen](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/90%20-%20Firewall%20Rules.png)

**Paso 2.** Desde la IP original de Kali (10.0.1.7), se ejecutan los escaneos habituales sin éxito.

![Escaneos bloqueados por filtro de IP](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/91%20-%20sT.png)

![Escaneo SYN bloqueado por filtro de IP](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/91%20-%20sS.png)

![Escaneo FIN bloqueado por filtro de IP](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/91%20-%20sF.png)

![Escaneo Null bloqueado por filtro de IP](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/91%20-%20sN.png)

![Escaneo Xmas bloqueado por filtro de IP](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/91%20-%20sX.png)

**Paso 3.** Se intenta el bypass mediante spoofing de IP con Nmap, sin modificar aún la configuración de red. Aunque el objetivo responde a `ping`, los escaneos con `-S 10.0.1.111` fallan con el error `setup_target: failed to determine route to 10.0.1.254`, porque el sistema no dispone de ruta para enviar tráfico con una IP origen que no está asignada a ninguna interfaz.

```bash
nmap -p22,80 -e eth0 -S 10.0.1.111 -sS 10.0.1.254 -Pn
```

![Primer intento de spoofing de IP sin éxito](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/92%20-%20First%20try.png)

```bash
nmap -e eth0 -S 10.0.1.111 10.0.1.254
```

![Tercer intento de spoofing sin ruta hacia el objetivo](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/95%20-%20Third%20Try%20(Fail).png)

**Paso 4.** Se añade la dirección permitida como IP secundaria en la interfaz `eth0`, de modo que el kernel pueda enrutar correctamente las respuestas asociadas al spoofing:

```bash
sudo ip addr add 10.0.1.111/24 dev eth0
```

![Asignación de IP secundaria 10.0.1.111 en eth0](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/96%20-%20Fourth%20Try.png)

**Paso 5.** Se contrasta el comportamiento sin y con spoofing. Un escaneo SYN estándar desde la IP principal (10.0.1.7), pese a tener la secundaria configurada, sigue reportando los puertos como **closed**, pues el firewall evalúa la IP origen real del flujo.

```bash
nmap -sS -p22,80 10.0.1.254
```

![Escaneo sin spoofing con IP secundaria configurada](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/97%20-%20No%20Spoofing.png)

**Paso 6.** Con la IP secundaria en la interfaz y la opción `-S`, el escaneo se realiza aparentando el origen 10.0.1.111 y los puertos 22 y 80 se detectan como **open**.

```bash
nmap -e eth0 -S 10.0.1.111 -sS -p22,80 10.0.1.254
```

![Spoofing de IP exitoso con Nmap](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/97%20-%20Success%20Spoofing.png)

**Paso 7 (alternativa).** Como método complementario, se puede sustituir por completo la dirección de la interfaz en lugar de usar `-S`. Tras detener NetworkManager y asignar únicamente 10.0.1.111/24 a `eth0`, los escaneos convencionales también alcanzan el objetivo.

```bash
sudo systemctl stop NetworkManager
sudo ip addr flush dev eth0
sudo ip addr add 10.0.1.111/24 dev eth0
sudo ip link set eth0 up
sudo systemctl start NetworkManager
```

![Reconfiguración completa de la interfaz con IP 10.0.1.111](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/93%20-%20Second%20try.png)

![Escaneos tras asignar IP permitida de forma exclusiva](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/94%20-%20Other%20Scans.png)

![Escaneo SYN tras asignar IP permitida de forma exclusiva](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/94%20-%20sS.png)

### Resultados y análisis

El filtrado por IP de origen bloquea correctamente el tráfico procedente de direcciones no incluidas en la lista blanca. El spoofing con `-S` no funciona de forma aislada: sin una IP local que coincida con la falsificada, Nmap no puede determinar la ruta hacia el objetivo. No obstante, al añadir 10.0.1.111 como dirección secundaria en `eth0`, el escaneo `nmap -e eth0 -S 10.0.1.111 -sS` evade el filtro y revela los puertos abiertos, demostrando que el bypass por spoofing es viable en el laboratorio cuando la pila de red del atacante está preparada para ello. La alternativa de reemplazar por completo la IP de la interfaz (paso 7) confirma el mismo efecto sin depender de `-S`, útil para comparar ambos enfoques de evasión.

---

## Ejercicio 10. Programación de scripts NSE

### Objetivo

Desarrollar un script de ejemplo para el motor **Nmap Scripting Engine (NSE)** en Lua, explicar su funcionamiento y demostrar su ejecución contra el servicio HTTP del objetivo.

### Desarrollo del script

Se elabora el fichero `scriptNSE.lua` (referenciado en la prueba como `scriptNmap.nse`) con la siguiente estructura:

```lua
local shortport = require "shortport"
local http = require "http"
local string = require "string"

description = [[Checks the HTTP Server header to determine if the target is running an Apache web server.]]
author = "Cyberlab User"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

portrule = shortport.http

action = function(host, port)
  local response = http.get(host, port, "/")
  if not response then
    return nil
  end
  local server_header = response.header['server']
  if server_header and string.match(string.lower(server_header), "apache") then
    return string.format("Detected (%s)", server_header)
  end
  return nil
end
```

**Descripción del código.** El script declara metadatos (descripción, autor, licencia y categorías *discovery* y *safe*). La regla `portrule = shortport.http` limita su ejecución a puertos HTTP habituales. En la función `action`, se realiza una petición GET a la raíz del servidor; si la cabecera `Server` de la respuesta contiene la cadena «apache» (sin distinguir mayúsculas), el script devuelve un mensaje con el valor detectado; en caso contrario, no reporta hallazgos.

![Código del script NSE en el editor](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/100%20-%20Script.png)

### Prueba del script

Desde Kali se invoca el script personalizado junto con detección de versiones:

```bash
nmap -sV --script ./scriptNmap.nse -p 80 10.0.1.254
```

La salida confirma el servicio **Apache httpd 2.4.58 (Ubuntu)** y muestra la línea generada por el script: `scriptNmap: Detected (Apache/2.4.58 (Ubuntu))`.

![Ejecución del script NSE y salida en Nmap](https://raw.githubusercontent.com/alejandroquinonesgamez/Nmap-Scans/main/Capturas/101%20-%20Salida.png)

### Resultados y análisis

El script NSE amplía Nmap con lógica personalizada de auditoría. En este ejemplo se automatiza la identificación del servidor web Apache a partir de la cabecera HTTP, lo que resulta útil en fases de enumeración de servicios dentro de un mismo entorno de laboratorio.

---

## Conclusiones

A lo largo de la práctica se ha constatado que la eficacia de un cortafuegos basado en iptables depende estrechamente del criterio de filtrado elegido: flags TCP, longitud de paquete, TTL, puerto origen, dirección MAC o IP. Cada modalidad de escaneo de Nmap genera un perfil de tráfico distinto, de modo que una regla que bloquea un tipo de sondeo puede dejar pasar otro.

Las técnicas de evasión —escaneos FIN, Null y Xmas, SYN stealth, fragmentación, `--data-length`, `--ttl`, `-g`, `--spoof-mac`, IP spoofing con `-S` (previa asignación de la IP en la interfaz), cambio real de MAC o IP, y scripts NSE— ilustran que la seguridad perimetral no puede basarse en un único mecanismo. Un diseño robusto combina varias capas de defensa, monitorización del tráfico anómalo y la asunción de que, en un entorno controlado como el laboratorio Cyberlab-v1, el atacante dispone de privilegios y conocimiento para adaptar sus herramientas.

Por último, las limitaciones propias del entorno virtual (segmentos L2, respuestas a IPs falsificadas, necesidad de privilegios root para `-sS`) deben tenerse en cuenta al extrapolar estos resultados a escenarios de producción.

---

*Informe elaborado como evidencia de la práctica «Escaneo y evasión de firewalls con Nmap». Todas las capturas referenciadas se encuentran en la carpeta `Capturas/` del mismo directorio.*
