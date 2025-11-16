#!/usr/bin/env python3
"""
Scorpion Security - Honeypot Avanzado
Sistema de Detección de Intrusiones v2.0
"""

import socket
import threading
import datetime
import os
import sys
import json
import time
import platform
from pathlib import Path
import subprocess
import re

# Colores para terminal
class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    END = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'
    MAGENTA = '\033[35m'
    WHITE = '\033[97m'
    BG_RED = '\033[41m'
    BG_GREEN = '\033[42m'


class HoneyPot:
    def __init__(self, ports):
        self.ports = ports
        self.running = True
        self.lock = threading.Lock()
        self.server_sockets = {}      # port -> socket
        self.blocked_ports = set()
        self.attack_stats = {
            'total_attempts': 0,
            'unique_ips': set(),
            'ports_targeted': {},
            'start_time': datetime.datetime.now()
        }
        # Intentamos usar la ruta del usuario; si falla, usamos la local
        self.log_path = Path(r"C:\Users\Scorpion Security\Documents\Pentesting\Honeypots_Logs")
        self.setup_directories()
        self.log_file = self.setup_logging()

    def setup_directories(self):
        """Crea directorios necesarios"""
        try:
            self.log_path.mkdir(parents=True, exist_ok=True)
        except Exception as e:
            print(f"{Colors.RED}[!] Error creando directorio: {e}{Colors.END}")
            print(f"{Colors.YELLOW}[*] Usando directorio local como respaldo{Colors.END}")
            self.log_path = Path("Honeypots_Logs")
            try:
                self.log_path.mkdir(exist_ok=True)
            except Exception:
                pass

    def setup_logging(self):
        """Configura el sistema de logging"""
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        log_file = self.log_path / f"honeypot_log_{timestamp}.json"
        # Crear archivo vacío si no existe
        try:
            if not log_file.exists():
                with open(log_file, 'w', encoding='utf-8') as f:
                    json.dump([], f)
        except Exception:
            pass
        return log_file

    def play_alert_sound(self):
        """Reproduce sonido de alerta (Windows: winsound)"""
        try:
            if platform.system() == "Windows":
                import winsound
                winsound.Beep(2500, 400)
                time.sleep(0.05)
                winsound.Beep(2000, 250)
            else:
                # alternativa para terminals que soportan \a
                print('\a', end='', flush=True)
        except Exception:
            # no fatal
            pass

    def get_mac_address(self, ip):
        """Obtiene dirección MAC del atacante (Windows arp)"""
        try:
            if platform.system() == "Windows":
                output = subprocess.check_output(f"arp -a {ip}", shell=True, stderr=subprocess.DEVNULL)
                output = output.decode('utf-8', errors='ignore')
                mac_pattern = r'([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})'
                match = re.search(mac_pattern, output)
                if match:
                    return match.group(0)
        except Exception:
            pass
        return "No disponible"

    def get_hostname(self, ip):
        """Obtiene hostname del atacante"""
        try:
            return socket.gethostbyaddr(ip)[0]
        except Exception:
            return "No disponible"

    def is_private_ip(self, ip):
        """Verifica si es una IP privada o local (RFC1918 aproximado)"""
        private_ranges = [
            ('127.', 'Localhost'),
            ('10.', 'Red Privada (Clase A)'),
            ('172.16.', 'Red Privada (Clase B)'),
            ('172.17.', 'Red Privada (Clase B)'),
            ('172.18.', 'Red Privada (Clase B)'),
            ('172.19.', 'Red Privada (Clase B)'),
            ('172.20.', 'Red Privada (Clase B)'),
            ('172.21.', 'Red Privada (Clase B)'),
            ('172.22.', 'Red Privada (Clase B)'),
            ('172.23.', 'Red Privada (Clase B)'),
            ('172.24.', 'Red Privada (Clase B)'),
            ('172.25.', 'Red Privada (Clase B)'),
            ('172.26.', 'Red Privada (Clase B)'),
            ('172.27.', 'Red Privada (Clase B)'),
            ('172.28.', 'Red Privada (Clase B)'),
            ('172.29.', 'Red Privada (Clase B)'),
            ('172.30.', 'Red Privada (Clase B)'),
            ('172.31.', 'Red Privada (Clase B)'),
            ('192.168.', 'Red Privada (Clase C)'),
            ('169.254.', 'APIPA (Link-Local)')
        ]
        for prefix, tipo in private_ranges:
            if ip.startswith(prefix):
                return True, tipo
        return False, None

    def get_geolocation(self, ip):
        """Obtiene geolocalización aproximada (requiere Internet). Si es privada, devuelve LOCAL."""
        es_privada, tipo_red = self.is_private_ip(ip)
        if es_privada:
            return {
                'pais': f'LOCAL ({tipo_red})',
                'region': 'Red Local',
                'ciudad': 'N/A',
                'isp': 'Red Interna',
                'organizacion': tipo_red,
                'as': 'N/A',
                'ip_tipo': 'Privada/Local'
            }
        try:
            import urllib.request
            import json as _json
            url = f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,org,as,query"
            with urllib.request.urlopen(url, timeout=3) as resp:
                data = _json.loads(resp.read().decode())
                if data.get('status') == 'success':
                    return {
                        'pais': data.get('country', 'N/A'),
                        'region': data.get('regionName', 'N/A'),
                        'ciudad': data.get('city', 'N/A'),
                        'isp': data.get('isp', 'N/A'),
                        'organizacion': data.get('org', 'N/A'),
                        'as': data.get('as', 'N/A'),
                        'ip_tipo': 'Pública'
                    }
        except Exception:
            pass
        return {
            'pais': 'N/A',
            'region': 'N/A',
            'ciudad': 'N/A',
            'isp': 'N/A',
            'organizacion': 'N/A',
            'as': 'N/A',
            'ip_tipo': 'Desconocida'
        }

    def parse_user_agent(self, user_agent):
        """Extrae información básica del User-Agent"""
        if not user_agent or user_agent == "Sin datos capturados":
            return {'navegador': 'No detectado', 'sistema_operativo': 'No detectado', 'dispositivo': 'No detectado'}
        so = 'Desconocido'
        ua = user_agent
        if 'Windows NT 10.0' in ua:
            so = 'Windows 10/11'
        elif 'Windows NT 6.3' in ua:
            so = 'Windows 8.1'
        elif 'Windows NT 6.2' in ua:
            so = 'Windows 8'
        elif 'Windows NT 6.1' in ua:
            so = 'Windows 7'
        elif 'Windows NT' in ua:
            so = 'Windows'
        elif 'Mac OS X' in ua:
            so = 'macOS'
        elif 'Linux' in ua and 'Android' not in ua:
            so = 'Linux'
        elif 'Android' in ua:
            so = 'Android'
        elif 'iPhone' in ua or 'iPad' in ua:
            so = 'iOS'

        navegador = 'Desconocido'
        l = ua.lower()
        if 'edg/' in ua or 'edge/' in ua:
            navegador = 'Microsoft Edge'
        elif 'chrome/' in ua and 'edg/' not in ua:
            navegador = 'Google Chrome'
        elif 'firefox/' in ua:
            navegador = 'Mozilla Firefox'
        elif 'safari/' in ua and 'chrome/' not in ua:
            navegador = 'Safari'
        elif 'opera/' in ua or 'opr/' in ua:
            navegador = 'Opera'
        elif 'msie' in ua or 'trident/' in ua:
            navegador = 'Internet Explorer'
        elif 'curl/' in l:
            navegador = 'curl (CLI)'
        elif 'wget/' in l:
            navegador = 'wget (CLI)'
        elif 'python-requests' in l:
            navegador = 'Python Requests'
        elif 'nmap' in l:
            navegador = 'Nmap Scanner'

        dispositivo = 'Desktop'
        if 'mobile' in l or 'android' in l:
            dispositivo = 'Móvil'
        elif 'tablet' in l or 'ipad' in l:
            dispositivo = 'Tablet'

        return {'navegador': navegador, 'sistema_operativo': so, 'dispositivo': dispositivo}

    def extract_http_info(self, datos):
        """Extrae información de peticiones HTTP (si aplica)"""
        info = {'user_agent': '', 'metodo': 'N/A', 'ruta': 'N/A', 'host': 'N/A'}
        try:
            lines = datos.split('\n')
            if lines:
                first_line = lines[0].split()
                if len(first_line) >= 2:
                    info['metodo'] = first_line[0]
                    info['ruta'] = first_line[1]
            for line in lines:
                if line.lower().startswith('user-agent:'):
                    info['user_agent'] = line.split(':', 1)[1].strip()
                elif line.lower().startswith('host:'):
                    info['host'] = line.split(':', 1)[1].strip()
        except Exception:
            pass
        return info

    def log_intrusion(self, event_data):
        """Registra intrusión en archivo log (JSON)"""
        try:
            logs = []
            if self.log_file.exists():
                with open(self.log_file, 'r', encoding='utf-8') as f:
                    try:
                        logs = json.load(f)
                    except json.JSONDecodeError:
                        logs = []
            logs.append(event_data)
            with open(self.log_file, 'w', encoding='utf-8') as f:
                json.dump(logs, f, indent=2, ensure_ascii=False)
        except Exception as e:
            print(f"{Colors.RED}[!] Error guardando log: {e}{Colors.END}")

    # --------------------  FUNCIONES DEFENSIVAS  --------------------
    def defensive_action(self, ip, port):
        """
        Ofrece al usuario opciones para bloquear IP o puerto.
        Se ejecuta después de detectar y loguear la intrusión.
        """
        # Intentamos preguntar; si no hay stdin (ej. demonio), simplemente retornamos.
        try:
            print(f"{Colors.YELLOW}[?]{Colors.END} ¿Deseas tomar acción defensiva? (bloquear puerto/IP) [s/n]: ", end="")
            respuesta = input().strip().lower()
        except Exception:
            return

        if respuesta != 's':
            print(f"{Colors.GREEN}[*] Sin acción defensiva aplicada.{Colors.END}\n")
            return

        print(f"\n{Colors.CYAN}[1]{Colors.END} Bloquear IP atacante ({ip})")
        print(f"{Colors.CYAN}[2]{Colors.END} Bloquear puerto {port}")
        print(f"{Colors.CYAN}[3]{Colors.END} Cancelar\n")

        try:
            opcion = input(f"{Colors.YELLOW}Selecciona una opción [1-3]: {Colors.END}").strip()
        except Exception:
            return

        if opcion == '1':
            self.block_ip(ip)
        elif opcion == '2':
            self.block_port(port)
        else:
            print(f"{Colors.RED}[!] Acción cancelada{Colors.END}\n")

    def block_ip(self, ip):
        """Bloquea una IP atacante según el sistema operativo."""
        print(f"{Colors.RED}[!] Intentando bloquear IP: {ip}{Colors.END}")
        try:
            if platform.system() == "Windows":
                rule_name = f"Bloqueo_IP_{ip}"
                cmd = [
                    "netsh", "advfirewall", "firewall", "add", "rule",
                    f"name={rule_name}", "dir=in", "action=block",
                    "remoteip=" + ip
                ]
                subprocess.run(cmd, capture_output=True, text=True)
            else:
                cmd = ["sudo", "iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"]
                subprocess.run(cmd, capture_output=True, text=True)
            print(f"{Colors.GREEN}[✓] IP {ip} bloqueada (intento realizado).{Colors.END}\n")
        except Exception as e:
            print(f"{Colors.RED}[!] Error bloqueando IP: {e}{Colors.END}\n")

    def block_port(self, port):
        """Bloquea un puerto en el firewall y cierra el listener local si existe."""
        print(f"{Colors.RED}[!] Intentando bloquear puerto {port}{Colors.END}")
        try:
            # Bloqueo local: cerrar socket del listener para que deje de aceptar conexiones
            with self.lock:
                if port in self.blocked_ports:
                    print(f"{Colors.YELLOW}[!] Puerto {port} ya está marcado como bloqueado.{Colors.END}\n")
                else:
                    # Cerrar socket del listener si existe
                    sock = self.server_sockets.get(port)
                    if sock:
                        try:
                            try:
                                sock.shutdown(socket.SHUT_RDWR)
                            except Exception:
                                pass
                            sock.close()
                        except Exception:
                            pass
                    self.blocked_ports.add(port)
            # Intento de bloquear a nivel de firewall
            if platform.system() == "Windows":
                rule_name = f"Bloqueo_Puerto_{port}"
                cmd = [
                    "netsh", "advfirewall", "firewall", "add", "rule",
                    f"name={rule_name}", "dir=in", "action=block",
                    "protocol=TCP", f"localport={port}"
                ]
                subprocess.run(cmd, capture_output=True, text=True)
            else:
                cmd = ["sudo", "iptables", "-A", "INPUT", "-p", "tcp", "--dport", str(port), "-j", "DROP"]
                subprocess.run(cmd, capture_output=True, text=True)
            print(f"{Colors.GREEN}[✓] Puerto {port} bloqueado (intento realizado).{Colors.END}\n")
        except Exception as e:
            print(f"{Colors.RED}[!] Error bloqueando puerto: {e}{Colors.END}\n")
    # ----------------------------------------------------------------

    def print_intrusion_alert(self, attacker_info):
        """Imprime alerta de intrusión con tabla detallada"""
        # Reproduce sonido de alerta en hilo aparte
        threading.Thread(target=self.play_alert_sound, daemon=True).start()

        # Encabezado de alerta
        print("\n" + f"{Colors.BG_RED}{Colors.WHITE}{Colors.BOLD}{'':^80}{Colors.END}")
        print(f"{Colors.BG_RED}{Colors.WHITE}{Colors.BOLD}{'⚠️  ALERTA DE INTRUSIÓN DETECTADA  ⚠️':^80}{Colors.END}")
        print(f"{Colors.BG_RED}{Colors.WHITE}{Colors.BOLD}{'':^80}{Colors.END}\n")

        timestamp = attacker_info.get('timestamp', 'N/A')
        print(f"{Colors.CYAN}┌{'─' * 78}┐{Colors.END}")
        print(f"{Colors.CYAN}│{Colors.END} {Colors.YELLOW}⏰ TIMESTAMP:{Colors.END} {Colors.WHITE}{timestamp:<62}{Colors.END} {Colors.CYAN}│{Colors.END}")
        print(f"{Colors.CYAN}├{'─' * 78}┤{Colors.END}")

        # Información de red
        print(f"{Colors.CYAN}│{Colors.END} {Colors.RED}{Colors.BOLD}📍 INFORMACIÓN DE RED{Colors.END}{' ' * 55}{Colors.CYAN}│{Colors.END}")
        print(f"{Colors.CYAN}├{'─' * 78}┤{Colors.END}")
        print(f"{Colors.CYAN}│{Colors.END} {Colors.GREEN}IP Atacante:{Colors.END}      {Colors.WHITE}{attacker_info.get('ip','N/A'):<59}{Colors.END} {Colors.CYAN}│{Colors.END}")
        print(f"{Colors.CYAN}│{Colors.END} {Colors.GREEN}Puerto Objetivo:{Colors.END}   {Colors.WHITE}{str(attacker_info.get('puerto','N/A')):<59}{Colors.END} {Colors.CYAN}│{Colors.END}")
        print(f"{Colors.CYAN}│{Colors.END} {Colors.GREEN}MAC Address:{Colors.END}      {Colors.WHITE}{attacker_info.get('mac','N/A'):<59}{Colors.END} {Colors.CYAN}│{Colors.END}")
        print(f"{Colors.CYAN}│{Colors.END} {Colors.GREEN}Hostname/DNS:{Colors.END}     {Colors.WHITE}{attacker_info.get('hostname','N/A'):<59}{Colors.END} {Colors.CYAN}│{Colors.END}")

        # Geolocalización
        geo = attacker_info.get('geolocalizacion', {})
        print(f"{Colors.CYAN}├{'─' * 78}┤{Colors.END}")
        print(f"{Colors.CYAN}│{Colors.END} {Colors.MAGENTA}{Colors.BOLD}🌍 GEOLOCALIZACIÓN{Colors.END}{' ' * 59}{Colors.CYAN}│{Colors.END}")
        print(f"{Colors.CYAN}├{'─' * 78}┤{Colors.END}")
        print(f"{Colors.CYAN}│{Colors.END} {Colors.GREEN}Tipo de IP:{Colors.END}       {Colors.WHITE}{geo.get('ip_tipo', 'N/A'):<59}{Colors.END} {Colors.CYAN}│{Colors.END}")
        print(f"{Colors.CYAN}│{Colors.END} {Colors.GREEN}País:{Colors.END}             {Colors.WHITE}{geo.get('pais', 'N/A'):<59}{Colors.END} {Colors.CYAN}│{Colors.END}")
        print(f"{Colors.CYAN}│{Colors.END} {Colors.GREEN}Región:{Colors.END}           {Colors.WHITE}{geo.get('region', 'N/A'):<59}{Colors.END} {Colors.CYAN}│{Colors.END}")
        print(f"{Colors.CYAN}│{Colors.END} {Colors.GREEN}Ciudad:{Colors.END}           {Colors.WHITE}{geo.get('ciudad', 'N/A'):<59}{Colors.END} {Colors.CYAN}│{Colors.END}")
        print(f"{Colors.CYAN}│{Colors.END} {Colors.GREEN}ISP:{Colors.END}              {Colors.WHITE}{geo.get('isp', 'N/A'):<59}{Colors.END} {Colors.CYAN}│{Colors.END}")
        print(f"{Colors.CYAN}│{Colors.END} {Colors.GREEN}Organización:{Colors.END}     {Colors.WHITE}{geo.get('organizacion', 'N/A'):<59}{Colors.END} {Colors.CYAN}│{Colors.END}")
        print(f"{Colors.CYAN}│{Colors.END} {Colors.GREEN}AS Number:{Colors.END}        {Colors.WHITE}{geo.get('as', 'N/A'):<59}{Colors.END} {Colors.CYAN}│{Colors.END}")

        # Sistema del atacante
        print(f"{Colors.CYAN}├{'─' * 78}┤{Colors.END}")
        print(f"{Colors.CYAN}│{Colors.END} {Colors.BLUE}{Colors.BOLD}💻 SISTEMA DEL ATACANTE{Colors.END}{' ' * 53}{Colors.CYAN}│{Colors.END}")
        print(f"{Colors.CYAN}├{'─' * 78}┤{Colors.END}")
        print(f"{Colors.CYAN}│{Colors.END} {Colors.GREEN}Sistema Operativo:{Colors.END} {Colors.WHITE}{attacker_info.get('sistema_operativo', 'No detectado'):<57}{Colors.END} {Colors.CYAN}│{Colors.END}")
        print(f"{Colors.CYAN}│{Colors.END} {Colors.GREEN}Navegador:{Colors.END}        {Colors.WHITE}{attacker_info.get('navegador', 'No detectado'):<59}{Colors.END} {Colors.CYAN}│{Colors.END}")
        print(f"{Colors.CYAN}│{Colors.END} {Colors.GREEN}Dispositivo:{Colors.END}      {Colors.WHITE}{attacker_info.get('dispositivo', 'No detectado'):<59}{Colors.END} {Colors.CYAN}│{Colors.END}")

        # Información del ataque
        print(f"{Colors.CYAN}├{'─' * 78}┤{Colors.END}")
        print(f"{Colors.CYAN}│{Colors.END} {Colors.YELLOW}{Colors.BOLD}🔍 DETALLES DEL ATAQUE{Colors.END}{' ' * 54}{Colors.CYAN}│{Colors.END}")
        print(f"{Colors.CYAN}├{'─' * 78}┤{Colors.END}")
        print(f"{Colors.CYAN}│{Colors.END} {Colors.GREEN}Tipo de Ataque:{Colors.END}   {Colors.WHITE}{attacker_info.get('tipo_ataque','N/A'):<59}{Colors.END} {Colors.CYAN}│{Colors.END}")
        print(f"{Colors.CYAN}│{Colors.END} {Colors.GREEN}Protocolo:{Colors.END}        {Colors.WHITE}{attacker_info.get('protocolo','N/A'):<59}{Colors.END} {Colors.CYAN}│{Colors.END}")

        # Información HTTP si existe
        if attacker_info.get('metodo_http') and attacker_info.get('metodo_http') != 'N/A':
            print(f"{Colors.CYAN}│{Colors.END} {Colors.GREEN}Método HTTP:{Colors.END}     {Colors.WHITE}{attacker_info.get('metodo_http', 'N/A'):<59}{Colors.END} {Colors.CYAN}│{Colors.END}")
            print(f"{Colors.CYAN}│{Colors.END} {Colors.GREEN}Ruta solicitada:{Colors.END}  {Colors.WHITE}{attacker_info.get('ruta_http', 'N/A'):<59}{Colors.END} {Colors.CYAN}│{Colors.END}")
            print(f"{Colors.CYAN}│{Colors.END} {Colors.GREEN}Host:{Colors.END}             {Colors.WHITE}{attacker_info.get('host_http', 'N/A'):<59}{Colors.END} {Colors.CYAN}│{Colors.END}")

        # Datos capturados (primeros 60 caracteres)
        datos_capturados = attacker_info.get('datos_capturados', '')
        if datos_capturados and datos_capturados != "Sin datos capturados":
            datos = datos_capturados[:60].replace('\n', ' ').replace('\r', '')
            print(f"{Colors.CYAN}│{Colors.END} {Colors.GREEN}Datos Capturados:{Colors.END} {Colors.WHITE}{datos:<59}{Colors.END} {Colors.CYAN}│{Colors.END}")

        print(f"{Colors.CYAN}└{'─' * 78}┘{Colors.END}\n")

        # Contador de intentos
        print(f"{Colors.YELLOW}[*] Total de intentos de intrusión: {Colors.RED}{Colors.BOLD}{self.attack_stats['total_attempts']}{Colors.END}")
        print(f"{Colors.YELLOW}[*] IPs únicas detectadas: {Colors.RED}{Colors.BOLD}{len(self.attack_stats['unique_ips'])}{Colors.END}\n")

    def get_service_name(self, port):
        """Retorna el nombre del servicio según el puerto"""
        services = {
            21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
            53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
            443: "HTTPS", 445: "SMB", 1433: "MSSQL", 3306: "MySQL",
            3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
            8080: "HTTP-Proxy", 8443: "HTTPS-Alt"
        }
        return services.get(port, f"Puerto-{port}")

    def handle_connection(self, client_socket, addr, port):
        """Maneja cada conexión entrante"""
        try:
            # Si el puerto está bloqueado en runtime, cerramos la conexión rápidamente
            with self.lock:
                if port in self.blocked_ports:
                    try:
                        client_socket.close()
                    except Exception:
                        pass
                    return

            # Actualizar estadísticas
            self.attack_stats['total_attempts'] += 1
            self.attack_stats['unique_ips'].add(addr[0])
            if port not in self.attack_stats['ports_targeted']:
                self.attack_stats['ports_targeted'][port] = 0
            self.attack_stats['ports_targeted'][port] += 1

            # Recopilar información del atacante
            ip_atacante = addr[0]
            mac_address = self.get_mac_address(ip_atacante)
            hostname = self.get_hostname(ip_atacante)

            # Intentar recibir datos
            client_socket.settimeout(3)
            datos_raw = ""
            try:
                raw = client_socket.recv(4096)
                if not raw:
                    datos_raw = "Sin datos capturados"
                else:
                    try:
                        datos_raw = raw.decode('utf-8', errors='ignore')
                    except Exception:
                        # mostrar representación parcial si no decodifica
                        datos_raw = str(raw[:200])
            except Exception:
                datos_raw = "Sin datos capturados"

            # Extraer info HTTP y user-agent
            http_info = self.extract_http_info(datos_raw or "")
            user_agent_info = self.parse_user_agent(http_info.get('user_agent', '') or '')

            # Geo
            geo_info = self.get_geolocation(ip_atacante)

            attacker_info = {
                'timestamp': datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                'ip': ip_atacante,
                'puerto': port,
                'mac': mac_address,
                'hostname': hostname,
                'geolocalizacion': geo_info,
                'tipo_ataque': self.get_service_name(port),
                'protocolo': 'TCP',
                'datos_capturados': (datos_raw or "Sin datos capturados").strip()[:200],
                'navegador': user_agent_info.get('navegador', 'No detectado'),
                'sistema_operativo': user_agent_info.get('sistema_operativo', 'No detectado'),
                'dispositivo': user_agent_info.get('dispositivo', 'No detectado'),
                'metodo_http': http_info.get('metodo', 'N/A'),
                'ruta_http': http_info.get('ruta', 'N/A'),
                'host_http': http_info.get('host', 'N/A'),
                'user_agent_completo': http_info.get('user_agent', '')
            }

            # Mostrar alerta y loguear
            self.print_intrusion_alert(attacker_info)
            self.log_intrusion(attacker_info)

            # Ofrecer acción defensiva (esto usa input() y puede bloquear el hilo)
            self.defensive_action(ip_atacante, port)

            # Responder simulando servicio
            self.simulate_service(client_socket, port)

        except Exception:
            # No queremos que un error rompa el listener
            pass
        finally:
            try:
                client_socket.close()
            except Exception:
                pass

    def simulate_service(self, sock, port):
        """Simula respuestas comunes de servicios para engañar al atacante"""
        try:
            responses = {
                21: b"220 FTP Server ready.\r\n",
                22: b"SSH-2.0-OpenSSH_8.2p1\r\n",
                23: b"Login: ",
                25: b"220 mail.server.com ESMTP\r\n",
                80: b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.41\r\n\r\n<html><body>OK</body></html>",
                443: b"",
                3306: b"\x4a\x00\x00\x00\x0a5.7.32\x00",
                3389: b"",
            }
            response = responses.get(port, b"Service Ready\r\n")
            if response:
                try:
                    sock.send(response)
                except Exception:
                    pass
                time.sleep(0.5)
        except Exception:
            pass

    def start_listener(self, port):
        """Inicia listener en un puerto"""
        try:
            # Si el puerto ya está bloqueado, evitamos arrancarlo
            with self.lock:
                if port in self.blocked_ports:
                    print(f"{Colors.YELLOW}[!] Puerto {port} está bloqueado y no se iniciará.{Colors.END}")
                    return

            server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                server_socket.bind(('0.0.0.0', port))
            except OSError:
                print(f"{Colors.RED}[!] Puerto {port} no disponible (bind fallido).{Colors.END}")
                return

            with self.lock:
                self.server_sockets[port] = server_socket

            server_socket.listen(5)
            server_socket.settimeout(1.0)

            while self.running:
                with self.lock:
                    if port in self.blocked_ports:
                        break
                try:
                    client_socket, addr = server_socket.accept()
                    thread = threading.Thread(
                        target=self.handle_connection,
                        args=(client_socket, addr, port),
                        daemon=True
                    )
                    thread.start()
                except socket.timeout:
                    continue
                except Exception:
                    break

            try:
                server_socket.close()
            except Exception:
                pass
            with self.lock:
                if port in self.server_sockets:
                    del self.server_sockets[port]

        except PermissionError:
            print(f"{Colors.RED}[!] Puerto {port} requiere privilegios de administrador{Colors.END}")
        except OSError:
            print(f"{Colors.RED}[!] Puerto {port} no disponible{Colors.END}")
        except Exception as e:
            if self.running:
                print(f"{Colors.RED}[!] Error en puerto {port}: {e}{Colors.END}")

    def start(self):
        """Inicia el honeypot"""
        print(f"\n{Colors.GREEN}{'═' * 80}{Colors.END}")
        print(f"{Colors.GREEN}{Colors.BOLD}🍯 HONEYPOT INICIADO - MONITOREO ACTIVO 🍯{Colors.END}")
        print(f"{Colors.GREEN}{'═' * 80}{Colors.END}\n")

        print(f"{Colors.CYAN}[+] Puertos monitoreados: {Colors.WHITE}{len(self.ports)}{Colors.END}")
        print(f"{Colors.CYAN}[+] Ruta de logs: {Colors.WHITE}{self.log_file}{Colors.END}")
        print(f"{Colors.CYAN}[+] Hora de inicio: {Colors.WHITE}{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{Colors.END}\n")

        # Mostrar puertos activos
        print(f"{Colors.YELLOW}[*] Puertos activos:{Colors.END}")
        for i, port in enumerate(sorted(self.ports)):
            service = self.get_service_name(port)
            end_char = "\n" if (i + 1) % 4 == 0 else ""
            print(f"    {Colors.GREEN}►{Colors.END} Puerto {Colors.WHITE}{port}{Colors.END} ({service})", end=end_char)
        print("\n")

        # Iniciar listeners
        threads = []
        for port in self.ports:
            thread = threading.Thread(target=self.start_listener, args=(port,), daemon=True)
            thread.start()
            threads.append(thread)

        print(f"{Colors.BG_GREEN}{Colors.WHITE}{Colors.BOLD} ✓ SISTEMA ACTIVO - Esperando conexiones... {Colors.END}")
        print(f"{Colors.YELLOW}[!] Presiona Ctrl+C para detener el honeypot{Colors.END}\n")
        print(f"{Colors.CYAN}{'─' * 80}{Colors.END}\n")

        try:
            while self.running:
                time.sleep(1)
        except KeyboardInterrupt:
            self.stop()

    def stop(self):
        """Detiene el honeypot"""
        print(f"\n\n{Colors.YELLOW}[*] Deteniendo honeypot...{Colors.END}")
        self.running = False
        time.sleep(1)

        # cerrar todos los sockets de listeners
        with self.lock:
            for port, sock in list(self.server_sockets.items()):
                try:
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except Exception:
                        pass
                    sock.close()
                except Exception:
                    pass
            self.server_sockets.clear()

        # Reporte final
        print(f"\n{Colors.CYAN}{'═' * 80}{Colors.END}")
        print(f"{Colors.CYAN}{Colors.BOLD}📊 REPORTE FINAL DE SESIÓN{Colors.END}")
        print(f"{Colors.CYAN}{'═' * 80}{Colors.END}\n")

        duration = datetime.datetime.now() - self.attack_stats['start_time']
        print(f"{Colors.GREEN}Duración total:{Colors.END} {Colors.WHITE}{duration}{Colors.END}")
        print(f"{Colors.GREEN}Total de intentos:{Colors.END} {Colors.RED}{Colors.BOLD}{self.attack_stats['total_attempts']}{Colors.END}")
        print(f"{Colors.GREEN}IPs únicas:{Colors.END} {Colors.RED}{Colors.BOLD}{len(self.attack_stats['unique_ips'])}{Colors.END}\n")

        if self.attack_stats['ports_targeted']:
            print(f"{Colors.YELLOW}Puertos más atacados:{Colors.END}")
            sorted_ports = sorted(self.attack_stats['ports_targeted'].items(), key=lambda x: x[1], reverse=True)
            for port, count in sorted_ports[:10]:
                service = self.get_service_name(port)
                print(f"  {Colors.CYAN}►{Colors.END} Puerto {Colors.WHITE}{port}{Colors.END} ({service}): {Colors.RED}{count}{Colors.END} intentos")

        print(f"\n{Colors.GREEN}[✓] Log guardado en:{Colors.END} {Colors.WHITE}{self.log_file}{Colors.END}")
        print(f"{Colors.CYAN}{'═' * 80}{Colors.END}\n")


def print_banner():
    """Imprime banner principal"""
    os.system('cls' if os.name == 'nt' else 'clear')

    banner = f"""
{Colors.CYAN}{'═' * 80}
{Colors.RED}{Colors.BOLD}
    ╔═╗┌─┐┌─┐┬─┐┌─┐┬┌─┐┌┐┌  ╔═╗┌─┐┌─┐┬ ┬┬─┐┬┌┬┐┬ ┬
    ╚═╗│  │ │├┬┘├─┘││ ││││  ╚═╗├┤ │  │ │├┬┘│ │ └┬┘
    ╚═╝└─┘└─┘┴└─┴  ┴└─┘┘└┘  ╚═╝└─┘└─┘└─┘┴└─┴ ┴  ┴ 
{Colors.END}
{Colors.YELLOW}              🍯 HONEYPOT - Sistema de Detección de Intrusiones 🍯
{Colors.CYAN}{'═' * 80}

{Colors.GREEN}    Versión:{Colors.END} {Colors.WHITE}2.0 Advanced{Colors.END}
{Colors.GREEN}    Desarrollador:{Colors.END} {Colors.WHITE}Scorpion Security Team{Colors.END}
{Colors.GREEN}    Fecha:{Colors.END} {Colors.WHITE}{datetime.datetime.now().strftime('%Y-%m-%d')}{Colors.END}

{Colors.CYAN}{'═' * 80}{Colors.END}
"""
    print(banner)


def get_port_configuration():
    """Menú de configuración de puertos"""
    print(f"\n{Colors.YELLOW}{Colors.BOLD}CONFIGURACIÓN DE PUERTOS A MONITORIZAR{Colors.END}\n")
    print(f"{Colors.CYAN}1.{Colors.END} {Colors.WHITE}Todos los puertos vulnerables (Recomendado){Colors.END}")
    print(f"{Colors.CYAN}2.{Colors.END} {Colors.WHITE}Introducir puertos manualmente{Colors.END}")
    print(f"{Colors.CYAN}3.{Colors.END} {Colors.WHITE}Introducir rangos de puertos{Colors.END}")
    print(f"{Colors.CYAN}4.{Colors.END} {Colors.WHITE}Salir{Colors.END}\n")

    while True:
        try:
            opcion = input(f"{Colors.GREEN}Selecciona una opción [1-4]:{Colors.END} ").strip()

            if opcion == "1":
                puertos = [
                    21, 22, 23, 25, 53, 80, 110, 143, 443, 445,
                    1433, 1521, 3306, 3389, 5432, 5900, 8080, 8443
                ]
                print(f"\n{Colors.GREEN}[✓] Seleccionados {len(puertos)} puertos vulnerables{Colors.END}")
                return puertos

            elif opcion == "2":
                print(f"\n{Colors.YELLOW}[*] Introduce los puertos separados por comas{Colors.END}")
                print(f"{Colors.YELLOW}[*] Ejemplo: 80, 443, 8080, 3306{Colors.END}")
                entrada = input(f"{Colors.GREEN}Puertos:{Colors.END} ").strip()

                puertos = []
                for p in entrada.split(','):
                    try:
                        puerto = int(p.strip())
                        if 1 <= puerto <= 65535:
                            puertos.append(puerto)
                        else:
                            print(f"{Colors.RED}[!] Puerto {puerto} fuera de rango (1-65535){Colors.END}")
                    except ValueError:
                        print(f"{Colors.RED}[!] '{p.strip()}' no es un puerto válido{Colors.END}")

                if puertos:
                    print(f"\n{Colors.GREEN}[✓] Seleccionados {len(puertos)} puertos{Colors.END}")
                    return list(set(puertos))
                else:
                    print(f"{Colors.RED}[!] No se seleccionaron puertos válidos{Colors.END}")

            elif opcion == "3":
                print(f"\n{Colors.YELLOW}[*] Introduce el rango de puertos{Colors.END}")
                print(f"{Colors.YELLOW}[*] Ejemplo: 8080-9000{Colors.END}")
                entrada = input(f"{Colors.GREEN}Rango:{Colors.END} ").strip()
                try:
                    if '-' in entrada:
                        inicio, fin = entrada.split('-')
                        inicio = int(inicio.strip())
                        fin = int(fin.strip())
                        if 1 <= inicio <= 65535 and 1 <= fin <= 65535 and inicio <= fin:
                            puertos = list(range(inicio, fin + 1))
                            print(f"\n{Colors.GREEN}[✓] Seleccionados {len(puertos)} puertos (del {inicio} al {fin}){Colors.END}")
                            if len(puertos) > 1000:
                                confirmar = input(f"{Colors.YELLOW}[!] Esto creará {len(puertos)} listeners. ¿Continuar? (s/n):{Colors.END} ").lower()
                                if confirmar == 's':
                                    return puertos
                            else:
                                return puertos
                        else:
                            print(f"{Colors.RED}[!] Rango inválido{Colors.END}")
                    else:
                        print(f"{Colors.RED}[!] Formato incorrecto. Use: inicio-fin{Colors.END}")
                except ValueError:
                    print(f"{Colors.RED}[!] Formato inválido{Colors.END}")

            elif opcion == "4":
                print(f"\n{Colors.YELLOW}[*] Saliendo...{Colors.END}")
                sys.exit(0)

            else:
                print(f"{Colors.RED}[!] Opción inválida{Colors.END}")

        except KeyboardInterrupt:
            print(f"\n\n{Colors.YELLOW}[*] Operación cancelada{Colors.END}")
            sys.exit(0)


def main():
    """Función principal"""
    try:
        if platform.system() == "Windows":
            try:
                import ctypes
                is_admin = ctypes.windll.shell32.IsUserAnAdmin()
                if not is_admin:
                    print(f"{Colors.YELLOW}[!] Advertencia: Se recomienda ejecutar como Administrador{Colors.END}")
                    print(f"{Colors.YELLOW}[!] Algunos puertos pueden no estar disponibles{Colors.END}")
                    input(f"\n{Colors.GREEN}Presiona Enter para continuar...{Colors.END}")
            except Exception:
                pass

        print_banner()
        puertos = get_port_configuration()
        honeypot = HoneyPot(puertos)
        honeypot.start()

    except KeyboardInterrupt:
        print(f"\n{Colors.YELLOW}[*] Programa terminado{Colors.END}")
        sys.exit(0)
    except Exception as e:
        print(f"\n{Colors.RED}[!] Error crítico: {e}{Colors.END}")
        sys.exit(1)


if __name__ == "__main__":
    main()
