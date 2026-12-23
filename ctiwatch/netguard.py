"""Proteção contra SSRF.

Bloqueia requisições HTTP a destinos internos — loopback, redes privadas, link-local (inclui o
endpoint de metadados de nuvem 169.254.169.254), multicast e reservados — e aceita só http/https.
É usado como event hook de `request` nos clientes httpx que buscam URLs influenciáveis pelo usuário
(sonda de status e feeds de serviços personalizados, busca de logo do cliente). Como o hook roda a
cada requisição, ele revalida também cada redirecionamento, fechando o truque de um host público
que redireciona para um endereço interno.
"""
import ipaddress
import socket

import httpx


class BlockedURLError(httpx.RequestError):
    """Destino recusado pela política de saída."""


def _ip_blocked(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast
            or addr.is_reserved or addr.is_unspecified)


def host_is_internal(host: str) -> bool:
    """True se o host é (ou resolve para) um endereço interno. Falha de DNS também bloqueia."""
    if not host:
        return True
    h = host.strip("[]")
    try:
        ipaddress.ip_address(h)      # host já é um IP literal
        return _ip_blocked(h)
    except ValueError:
        pass                          # host é um nome: resolve e checa todos os IPs
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return True
    return any(_ip_blocked(info[4][0]) for info in infos)


def check_url(url) -> None:
    u = httpx.URL(str(url))
    if u.scheme not in ("http", "https"):
        raise BlockedURLError(f"esquema não permitido: {u.scheme or '(vazio)'}")
    if host_is_internal(u.host):
        raise BlockedURLError(f"destino interno bloqueado: {u.host}")


def request_hook(request: httpx.Request) -> None:
    check_url(request.url)


# event_hooks pronto para passar a httpx.Client(event_hooks=netguard.HOOKS)
HOOKS = {"request": [request_hook]}
