"""Active Directory mapping functionality"""
import json
from ldap3 import Server, Connection, ALL, NTLM, SUBTREE


def scan_ad_structure(dc_ip, domain, username, password, use_ssl=False):
    """
    Сканирует структуру Active Directory и возвращает граф
    
    Returns:
        dict: {
            'nodes': [{'id': str, 'label': str, 'type': str, 'group': str}],
            'edges': [{'from': str, 'to': str, 'label': str}]
        }
    """
    nodes = []
    edges = []
    
    try:
        # Подключение к AD
        if '\\' not in username and '@' not in username:
            full_username = f"{domain}\\{username}"
        else:
            full_username = username
        
        server = Server(dc_ip, get_info=ALL, use_ssl=use_ssl)
        conn = Connection(
            server,
            user=full_username,
            password=password,
            authentication=NTLM,
            auto_bind=True
        )
        
        # Получаем базовый DN
        domain_parts = domain.split('.')
        base_dn = ','.join([f'DC={part}' for part in domain_parts])
        
        # Добавляем корневой узел домена
        nodes.append({
            'id': base_dn,
            'label': domain,
            'type': 'domain',
            'group': 'domain'
        })
        
        # Сканируем OU (Organizational Units)
        conn.search(
            search_base=base_dn,
            search_filter='(objectClass=organizationalUnit)',
            search_scope=SUBTREE,
            attributes=['name', 'distinguishedName', 'description']
        )
        
        for entry in conn.entries[:50]:  # Лимит для производительности
            ou_dn = str(entry.distinguishedName)
            ou_name = str(entry.name) if hasattr(entry, 'name') else ou_dn
            nodes.append({
                'id': ou_dn,
                'label': ou_name,
                'type': 'ou',
                'group': 'ou',
                'description': str(entry.description) if hasattr(entry, 'description') else ''
            })
            
            # Связь с родительским контейнером
            parent_dn = ','.join(ou_dn.split(',')[1:])
            if parent_dn:
                edges.append({
                    'from': parent_dn,
                    'to': ou_dn,
                    'label': 'содержит'
                })
        
        # Сканируем пользователей
        conn.search(
            search_base=base_dn,
            search_filter='(&(objectClass=user)(objectCategory=person))',
            search_scope=SUBTREE,
            attributes=['sAMAccountName', 'distinguishedName', 'memberOf', 'userAccountControl']
        )
        
        users_count = 0
        for entry in conn.entries[:100]:  # Лимит
            if users_count >= 100:
                break
            user_dn = str(entry.distinguishedName)
            username = str(entry.sAMAccountName) if hasattr(entry, 'sAMAccountName') else user_dn
            
            # Проверка активности аккаунта
            is_disabled = False
            if hasattr(entry, 'userAccountControl'):
                uac = int(entry.userAccountControl)
                is_disabled = bool(uac & 0x0002)
            
            nodes.append({
                'id': user_dn,
                'label': username,
                'type': 'user',
                'group': 'user',
                'disabled': is_disabled
            })
            
            # Связь с OU
            parent_dn = ','.join(user_dn.split(',')[1:])
            edges.append({
                'from': parent_dn,
                'to': user_dn,
                'label': 'член'
            })
            
            users_count += 1
        
        # Сканируем группы
        conn.search(
            search_base=base_dn,
            search_filter='(objectClass=group)',
            search_scope=SUBTREE,
            attributes=['sAMAccountName', 'distinguishedName', 'member']
        )
        
        groups_count = 0
        for entry in conn.entries[:50]:  # Лимит
            if groups_count >= 50:
                break
            group_dn = str(entry.distinguishedName)
            group_name = str(entry.sAMAccountName) if hasattr(entry, 'sAMAccountName') else group_dn
            
            nodes.append({
                'id': group_dn,
                'label': group_name,
                'type': 'group',
                'group': 'group'
            })
            
            # Связь с OU
            parent_dn = ','.join(group_dn.split(',')[1:])
            edges.append({
                'from': parent_dn,
                'to': group_dn,
                'label': 'содержит'
            })
            
            # Членство в группах
            if hasattr(entry, 'member'):
                members = entry.member if isinstance(entry.member, list) else [entry.member]
                for member_dn in members[:20]:  # Лимит членов
                    edges.append({
                        'from': group_dn,
                        'to': str(member_dn),
                        'label': 'включает'
                    })
            
            groups_count += 1
        
        # Сканируем компьютеры
        conn.search(
            search_base=base_dn,
            search_filter='(objectClass=computer)',
            search_scope=SUBTREE,
            attributes=['sAMAccountName', 'distinguishedName', 'operatingSystem']
        )
        
        computers_count = 0
        for entry in conn.entries[:50]:  # Лимит
            if computers_count >= 50:
                break
            comp_dn = str(entry.distinguishedName)
            comp_name = str(entry.sAMAccountName) if hasattr(entry, 'sAMAccountName') else comp_dn
            os_info = str(entry.operatingSystem) if hasattr(entry, 'operatingSystem') else ''
            
            nodes.append({
                'id': comp_dn,
                'label': comp_name.replace('$', ''),
                'type': 'computer',
                'group': 'computer',
                'os': os_info
            })
            
            # Связь с OU
            parent_dn = ','.join(comp_dn.split(',')[1:])
            edges.append({
                'from': parent_dn,
                'to': comp_dn,
                'label': 'член'
            })
            
            computers_count += 1
        
        conn.unbind()
        
        return {
            'success': True,
            'nodes': nodes,
            'edges': edges,
            'stats': {
                'total_nodes': len(nodes),
                'users': users_count,
                'groups': groups_count,
                'computers': computers_count,
                'ous': len([n for n in nodes if n['type'] == 'ou'])
            }
        }
        
    except Exception as e:
        return {
            'success': False,
            'error': str(e),
            'nodes': [],
            'edges': []
        }
