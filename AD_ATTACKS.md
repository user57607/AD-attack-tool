# Способы атак на Active Directory

## 1. **Password-Based Attacks**

### Password Spray ✅ (реализовано)
- Один пароль на всех пользователей
- С задержками для избежания блокировки
- **Инструмент:** NetExec (nxc)

### Brute Force
- Перебор паролей для конкретного пользователя
- Подвергает риску блокировку аккаунта
- Медленнее чем spray, но более целевой

### Default Credentials
- Поиск дефолтных паролей админов
- Common: `admin/admin`, `administrator/password`, `Guest/`

---

## 2. **Kerberos-Based Attacks** 🎯

### AS-REP Roasting ✅ (проверяется)
- **Требование:** Пользователи без "Kerberos Preauth"
- **Процесс:** Получить TGT без пароля → офлайн crack
- **Флаг:** DONT_REQ_PREAUTH (UF_DONT_REQUIRE_PREAUTH)
- **Инструмент:** impacket GetNPUsers.py

```bash
GetNPUsers.py -usersfile users.txt -format john contoso.local/
hashcat -m 18200 hashes.txt wordlist.txt
```

### Kerberoasting ✅ (проверяется)
- **Требование:** Пользователи с SPN (servicePrincipalName)
- **Процесс:** Запросить TGS → офлайн crack пароля
- **Мишени:** Service accounts (SQL, Exchange, IIS)
- **Инструмент:** impacket GetUserSPNs.py или Rubeus.exe

```bash
GetUserSPNs.py contoso.local/john:password -request
hashcat -m 13100 hashes.txt wordlist.txt
```

### Constrained Delegation Abuse
- **Требование:** Компьютер с "Constrained Delegation"
- **Процесс:** Использовать делегацию для impersonation
- **Результат:** Выполнить команды от имени другого пользователя
- **Инструмент:** impacket getST.py, Rubeus.exe

### Unconstrained Delegation ✅ (проверяется)
- **Требование:** Объект с UF_TRUSTED_FOR_DELEGATION
- **Процесс:** Захватить TGT другого пользователя
- **Результат:** Создать Golden Ticket
- **Инструмент:** impacket spnroast.py, Rubeus.exe

---

## 3. **Misconfiguration Attacks** ✅ (проверяются)

### NULL LDAP Bind ✅
- **Проблема:** LDAP разрешает анонимное подключение
- **Результат:** Чтение всей информации из AD
- **Fix:** Отключить null bind на контроллере

### Password in Description ✅
- **Проблема:** Пароли хранятся в `description`, `info`, etc.
- **Результат:** Любой с доступом на чтение видит пароли
- **Fix:** Удалить пароли, использовать vault

### LDAP Signing Not Required ✅
- **Проблема:** LDAP трафик не подписан
- **Результат:** MITM атака, LDAP Relay
- **Fix:** Требовать LDAP signing

### Old Operating Systems ✅
- **Проблема:** Windows XP, Vista, 7, Server 2003
- **Результат:** Множество известных уязвимостей
- **Fix:** Обновить ОС или выключить

### Excessive Admin Rights ✅
- **Проблема:** Слишком много администраторов
- **Результат:** Больше целей для компрометации
- **Fix:** Audit и соблюдение принципа least privilege

---

## 4. **Privilege Escalation**

### Token Impersonation
- **Требование:** Получить token привилегированного пользователя
- **Процесс:** Использовать привилегии другого пользователя
- **Инструмент:** Incognito, Meterpreter

### UAC Bypass
- **Требование:** Администратор (не SYSTEM)
- **Процесс:** Обойти User Account Control
- **Результат:** Получить SYSTEM привилегии
- **Инструмент:** UAC bypass exploits

### Guest Account Exploitation ✅
- **Требование:** Guest аккаунт включен
- **Процесс:** Вход под гостем без пароля
- **Fix:** Отключить гостевой аккаунт

---

## 5. **Lateral Movement**

### PsExec / WMI RCE
- **Требование:** Admin права на целевом компьютере
- **Процесс:** Удаленное выполнение команд
- **Инструмент:** PsExec, impacket atexec.py

### Scheduled Task Creation
- **Требование:** Admin/SYSTEM на компьютере
- **Процесс:** Создать scheduled task с payload
- **Инструмент:** impacket atexec.py

### Pass-the-Hash
- **Требование:** NT hash пользователя
- **Процесс:** Использовать hash вместо пароля
- **Условие:** SMB signing не требуется
- **Инструмент:** impacket wmiexec.py -hashes

---

## 6. **Domain Escalation**

### DCSync Attack
- **Требование:** Права на репликацию (DS-Replication-Get-Changes)
- **Процесс:** Запросить NTLM hashes всех пользователей
- **Результат:** Полная компрометация домена
- **Инструмент:** impacket secretsdump.py, Mimikatz

### Golden Ticket
- **Требование:** KRBTGT hash
- **Процесс:** Создать TGT с любым пользователем
- **Результат:** Неограниченный доступ до истечения ticket
- **Инструмент:** Rubeus.exe, Mimikatz

### Silver Ticket
- **Требование:** Hash сервис-аккаунта
- **Процесс:** Создать TGS для конкретного сервиса
- **Результат:** Доступ к конкретному сервису
- **Инструмент:** Rubeus.exe, Mimikatz

---

## 7. **Credential Harvesting** ✅ (DonPAPI)

### DonPAPI Extraction
- **Источники:** DPAPI, браузеры, RDP, Wi-Fi, сертификаты
- **Результат:** Базa паролей и credentials
- **Использование:** Password spray, lateral movement
- **Инструмент:** DonPAPI (интегрировано в DonPwner)

---

## 8. **Defense Evasion**

### Living off the Land
- Использовать встроенные инструменты (PowerShell, WMI, etc.)
- Минимизировать artifacts на диске

### OPSEC
- Использовать прокси для трафика
- Скрывать активность в логах
- Использовать техники evasion

---

## Матрица DonPwner vs Способы атак

| Способ атаки | DonPwner | Статус |
|--------------|----------|--------|
| **Password Spray** | Attack | ✅ Полностью |
| **AS-REP Roasting** | Vulnerabilities | ✅ Проверяется |
| **Kerberoasting** | Vulnerabilities | ✅ Проверяется |
| **Unconstrained Delegation** | Vulnerabilities | ✅ Проверяется |
| **NULL LDAP Bind** | Vulnerabilities | ✅ Проверяется |
| **Password in Description** | Vulnerabilities | ✅ Проверяется |
| **DCSync** | DCSync | ✅ Полностью |
| **Golden Ticket** | - | ❌ Требует отдельного инструмента |
| **PsExec / WMI** | - | ❌ Требует отдельного инструмента |
| **AD Enumeration** | Map | ✅ Полностью |

---

## Рекомендации защиты

### ✅ Обязательно
1. Требовать Kerberos Preauth для всех пользователей
2. Отключить Unconstrained Delegation
3. Требовать LDAP signing
4. Удалить пароли из атрибутов
5. Отключить null LDAP bind
6. Минимизировать админ права
7. Обновить старые ОС

### ⚠️ Рекомендуется
1. Использовать Azure AD для облачных ресурсов
2. Мониторить DCSync попытки
3. Использовать EDR для detection
4. Регулярный аудит прав доступа
5. MFA для привилегированных аккаунтов
6. Отключить Guest аккаунт
7. Защита KRBTGT hash

### 🔍 Мониторинг
- Event ID 4768 (TGT request без preauth)
- Event ID 4769 (TGS request)
- Event ID 3101 (LDAP replication)
- Event ID 4742 (Password spray)
