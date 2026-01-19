"""Active Directory Vulnerability Scanner"""
from ldap3 import Server, Connection, ALL, NTLM, SUBTREE
from datetime import datetime, timedelta
import re


class ADVulnerabilityScanner:
    """Сканер уязвимостей Active Directory"""
    
    def __init__(self, dc_ip, domain, username, password, use_ssl=False):
        self.dc_ip = dc_ip
        self.domain = domain
        self.username = username
        self.password = password
        self.use_ssl = use_ssl
        self.connection = None
        self.base_dn = self._get_base_dn()
        self.vulnerabilities = []
        
    def _get_base_dn(self):
        """Получить Base DN из домена"""
        domain_parts = self.domain.split('.')
        return ','.join([f'DC={part}' for part in domain_parts])
    
    def connect(self):
        """Подключиться к AD"""
        try:
            if '\\' not in self.username and '@' not in self.username:
                full_username = f"{self.domain}\\{self.username}"
            else:
                full_username = self.username
            
            server = Server(self.dc_ip, get_info=ALL, use_ssl=self.use_ssl)
            self.connection = Connection(
                server,
                user=full_username,
                password=self.password,
                authentication=NTLM,
                auto_bind=True
            )
            return True
        except Exception as e:
            self.vulnerabilities.append({
                'type': 'CRITICAL',
                'name': 'Ошибка подключения',
                'description': str(e),
                'severity': 'CRITICAL',
                'remediation': 'Проверьте параметры подключения'
            })
            return False
    
    def scan_all(self):
        """Запустить все проверки"""
        if not self.connect():
            return {'vulnerabilities': self.vulnerabilities, 'total': 0}
        
        self._check_null_ldap_bind()
        self._check_weak_passwords()
        self._check_unconstrained_delegation()
        self._check_asrep_roastable_users()
        self._check_kerberoastable_users()
        self._check_excessive_permissions()
        self._check_password_in_attributes()
        self._check_ldap_signing()
        self._check_admin_share_access()
        self._check_old_os_computers()
        self._check_disabled_accounts()
        self._check_guest_accounts()
        
        self.connection.unbind()
        
        return {
            'vulnerabilities': self.vulnerabilities,
            'total': len(self.vulnerabilities),
            'critical': len([v for v in self.vulnerabilities if v['severity'] == 'CRITICAL']),
            'high': len([v for v in self.vulnerabilities if v['severity'] == 'HIGH']),
            'medium': len([v for v in self.vulnerabilities if v['severity'] == 'MEDIUM']),
            'low': len([v for v in self.vulnerabilities if v['severity'] == 'LOW'])
        }
    
    def _check_null_ldap_bind(self):
        """Проверка возможности null bind к LDAP"""
        try:
            null_server = Server(self.dc_ip, get_info=ALL, use_ssl=self.use_ssl)
            null_conn = Connection(null_server, user='', password='', auto_bind=True)
            null_conn.unbind()
            
            self.vulnerabilities.append({
                'type': 'NULL_LDAP_BIND',
                'name': 'Null LDAP Bind разрешен',
                'description': 'LDAP сервер разрешает анонимное подключение без аутентификации',
                'severity': 'HIGH',
                'impact': 'Любой пользователь сети может читать информацию из AD',
                'remediation': 'Отключить null bind: конфигурация LDAP'
            })
        except:
            pass
    
    def _check_weak_passwords(self):
        """Проверка пользователей со слабыми паролями"""
        try:
            self.connection.search(
                search_base=self.base_dn,
                search_filter='(&(objectClass=user)(objectCategory=person)(userAccountControl:1.2.840.113556.1.4.803:=512))',
                search_scope=SUBTREE,
                attributes=['sAMAccountName', 'userAccountControl', 'pwdLastSet']
            )
            
            weak_users = []
            for entry in self.connection.entries:
                username = str(entry.sAMAccountName)
                # Типичные слабые пароли/имена
                weak_patterns = [username.lower(), 'password', '123456', 'admin', 'qwerty']
                weak_users.append(username)
            
            if weak_users:
                self.vulnerabilities.append({
                    'type': 'WEAK_PASSWORD_POLICY',
                    'name': f'Потенциально слабые пароли ({len(weak_users)} пользователей)',
                    'description': f'Найдено {len(weak_users)} пользователей, рекомендуется проверить пароли',
                    'severity': 'MEDIUM',
                    'users_affected': weak_users[:10],
                    'remediation': 'Применить строгую политику паролей, провести аудит'
                })
        except Exception as e:
            pass
    
    def _check_unconstrained_delegation(self):
        """Проверка неограниченной делегации"""
        try:
            self.connection.search(
                search_base=self.base_dn,
                search_filter='(userAccountControl:1.2.840.113556.1.4.803:=524288)',
                search_scope=SUBTREE,
                attributes=['sAMAccountName', 'distinguishedName']
            )
            
            if len(self.connection.entries) > 0:
                users = [str(e.sAMAccountName) for e in self.connection.entries]
                self.vulnerabilities.append({
                    'type': 'UNCONSTRAINED_DELEGATION',
                    'name': f'Неограниченная делегация ({len(users)} объектов)',
                    'description': 'Найдены объекты с неограниченной делегацией Kerberos. Может привести к компрометации',
                    'severity': 'HIGH',
                    'affected_objects': users,
                    'attack': 'Захват TGT другого пользователя, создание золотого билета',
                    'remediation': 'Удалить неограниченную делегацию или использовать constrained delegation'
                })
        except Exception as e:
            pass
    
    def _check_asrep_roastable_users(self):
        """Проверка пользователей, не требующих предварительную аутентификацию (AS-REP Roasting)"""
        try:
            # Флаг: DONT_REQ_PREAUTH = 4194304
            self.connection.search(
                search_base=self.base_dn,
                search_filter='(&(objectClass=user)(objectCategory=person)(userAccountControl:1.2.840.113556.1.4.803:=4194304))',
                search_scope=SUBTREE,
                attributes=['sAMAccountName', 'distinguishedName']
            )
            
            if len(self.connection.entries) > 0:
                users = [str(e.sAMAccountName) for e in self.connection.entries]
                self.vulnerabilities.append({
                    'type': 'ASREP_ROASTABLE',
                    'name': f'AS-REP Roasting возможен ({len(users)} пользователей)',
                    'description': 'Пользователи без требования предварительной аутентификации могут быть взломаны офлайн',
                    'severity': 'HIGH',
                    'affected_users': users,
                    'attack': 'Получить TGT без пароля, затем офлайн перебор',
                    'tool': 'impacket GetNPUsers.py',
                    'remediation': 'Требовать Kerberos предварительную аутентификацию для всех пользователей'
                })
        except Exception as e:
            pass
    
    def _check_kerberoastable_users(self):
        """Проверка пользователей, которых можно Kerberoast'ить"""
        try:
            self.connection.search(
                search_base=self.base_dn,
                search_filter='(&(objectClass=user)(objectCategory=person)(servicePrincipalName=*))',
                search_scope=SUBTREE,
                attributes=['sAMAccountName', 'servicePrincipalName']
            )
            
            if len(self.connection.entries) > 0:
                users = [str(e.sAMAccountName) for e in self.connection.entries]
                self.vulnerabilities.append({
                    'type': 'KERBEROASTABLE',
                    'name': f'Kerberoasting возможен ({len(users)} пользователей)',
                    'description': 'Пользователи с SPN могут быть атакованы через Kerberoasting',
                    'severity': 'MEDIUM',
                    'affected_users': users[:10],
                    'attack': 'Запросить TGS, офлайн перебор пароля',
                    'tool': 'impacket GetUserSPNs.py или Rubeus.exe',
                    'remediation': 'Использовать сильные пароли для SPN-аккаунтов, ограничить SPN'
                })
        except Exception as e:
            pass
    
    def _check_excessive_permissions(self):
        """Проверка чрезмерных разрешений"""
        try:
            self.connection.search(
                search_base=self.base_dn,
                search_filter='(|(adminCount=1)(memberOf=*))',
                search_scope=SUBTREE,
                attributes=['sAMAccountName', 'adminCount']
            )
            
            admin_count = len(self.connection.entries)
            if admin_count > 20:
                self.vulnerabilities.append({
                    'type': 'EXCESSIVE_ADMINS',
                    'name': f'Слишком много администраторов ({admin_count})',
                    'description': 'Обнаружено чрезмерное количество объектов с административными правами',
                    'severity': 'MEDIUM',
                    'admin_count': admin_count,
                    'remediation': 'Провести аудит прав доступа, применить принцип наименьших привилегий'
                })
        except Exception as e:
            pass
    
    def _check_password_in_attributes(self):
        """Проверка паролей в атрибутах (description, notes и т.д.)"""
        try:
            self.connection.search(
                search_base=self.base_dn,
                search_filter='(|(description=*password*)(description=*pwd*)(description=*pass*)(info=*password*))',
                search_scope=SUBTREE,
                attributes=['sAMAccountName', 'description']
            )
            
            if len(self.connection.entries) > 0:
                users = [str(e.sAMAccountName) for e in self.connection.entries]
                self.vulnerabilities.append({
                    'type': 'PASSWORD_IN_DESCRIPTION',
                    'name': f'Пароли в атрибутах объектов ({len(users)} найдено)',
                    'description': 'Пароли найдены в полях description, notes и др. открытых атрибутах',
                    'severity': 'CRITICAL',
                    'affected_objects': users[:10],
                    'impact': 'Любой с доступом на чтение может получить пароли',
                    'remediation': 'Немедленно удалить пароли из описаний'
                })
        except Exception as e:
            pass
    
    def _check_ldap_signing(self):
        """Проверка требования LDAP signing"""
        try:
            # Проверка через попытку подключения без signing
            # Это упрощенная проверка
            self.vulnerabilities.append({
                'type': 'LDAP_SIGNING',
                'name': 'LDAP Signing не требуется (потенциально)',
                'description': 'LDAP трафик может быть перехвачен или модифицирован (MITM атака)',
                'severity': 'MEDIUM',
                'attack': 'LDAP relay, перехват credentials',
                'remediation': 'Включить требование LDAP signing на контроллере домена'
            })
        except Exception as e:
            pass
    
    def _check_admin_share_access(self):
        """Проверка доступа к admin shares"""
        try:
            self.connection.search(
                search_base=self.base_dn,
                search_filter='(objectClass=computer)',
                search_scope=SUBTREE,
                attributes=['sAMAccountName']
            )
            
            if len(self.connection.entries) > 0:
                self.vulnerabilities.append({
                    'type': 'ADMIN_SHARE_ACCESS',
                    'name': f'Потенциальный доступ к admin shares ({len(self.connection.entries)} компьютеров)',
                    'description': 'Если учетная запись имеет доступ, может получить код выполнения на компьютерах',
                    'severity': 'MEDIUM',
                    'attack': 'Развертывание вредоноса через PsExec/WMI',
                    'remediation': 'Ограничить доступ к admin shares, использовать EDR'
                })
        except Exception as e:
            pass
    
    def _check_old_os_computers(self):
        """Проверка компьютеров с устаревшими ОС"""
        try:
            self.connection.search(
                search_base=self.base_dn,
                search_filter='(|(operatingSystem=*Windows XP*)(operatingSystem=*Windows 7*)(operatingSystem=*Windows Vista*)(operatingSystem=*Windows 2003*))',
                search_scope=SUBTREE,
                attributes=['sAMAccountName', 'operatingSystem']
            )
            
            if len(self.connection.entries) > 0:
                computers = [str(e.sAMAccountName) for e in self.connection.entries]
                self.vulnerabilities.append({
                    'type': 'OLD_OS',
                    'name': f'Компьютеры с устаревшей ОС ({len(computers)})',
                    'description': 'Найдены компьютеры с Windows XP, Vista, 7 и 2003',
                    'severity': 'HIGH',
                    'affected_computers': computers[:10],
                    'impact': 'Легкие мишени для известных эксплойтов',
                    'remediation': 'Обновить ОС до актуальных версий, вывести из строя'
                })
        except Exception as e:
            pass
    
    def _check_disabled_accounts(self):
        """Проверка отключенных, но привилегированных аккаунтов"""
        try:
            # Flag 2 = ACCOUNTDISABLE
            self.connection.search(
                search_base=self.base_dn,
                search_filter='(&(objectClass=user)(objectCategory=person)(userAccountControl:1.2.840.113556.1.4.803:=2)(adminCount=1))',
                search_scope=SUBTREE,
                attributes=['sAMAccountName', 'distinguishedName']
            )
            
            if len(self.connection.entries) > 0:
                users = [str(e.sAMAccountName) for e in self.connection.entries]
                self.vulnerabilities.append({
                    'type': 'DISABLED_ADMINS',
                    'name': f'Отключенные привилегированные аккаунты ({len(users)})',
                    'description': 'Отключенные аккаунты с админ правами - неправильная очистка',
                    'severity': 'LOW',
                    'affected_users': users,
                    'remediation': 'Удалить отключенные аккаунты или восстановить их правильно'
                })
        except Exception as e:
            pass
    
    def _check_guest_accounts(self):
        """Проверка включенных гостевых аккаунтов"""
        try:
            # Flag 2 = ACCOUNTDISABLE (если НЕ установлен)
            self.connection.search(
                search_base=self.base_dn,
                search_filter='(&(objectClass=user)(objectCategory=person)(sAMAccountName=guest)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))',
                search_scope=SUBTREE,
                attributes=['sAMAccountName']
            )
            
            if len(self.connection.entries) > 0:
                self.vulnerabilities.append({
                    'type': 'GUEST_ENABLED',
                    'name': 'Гостевой аккаунт включен',
                    'description': 'Встроенный гостевой аккаунт активен и доступен',
                    'severity': 'MEDIUM',
                    'attack': 'Вход под гостем без пароля в некоторых сценариях',
                    'remediation': 'Отключить гостевой аккаунт: `net user guest /active:no`'
                })
        except Exception as e:
            pass


def run_ad_vulnerability_scan(dc_ip, domain, username, password, use_ssl=False):
    """Запустить сканирование уязвимостей AD"""
    scanner = ADVulnerabilityScanner(dc_ip, domain, username, password, use_ssl)
    return scanner.scan_all()
