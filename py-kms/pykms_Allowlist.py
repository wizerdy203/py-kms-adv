"""Fail-closed source IP policy for incoming TCP connections."""
import ipaddress
import logging
import os
from pathlib import Path

DEFAULT_PATH = Path(__file__).resolve().with_name('allowlist.txt')
MAPPED_NETWORK = ipaddress.ip_network('::ffff:0:0/96')


def client_allowed(client_address, path=None, logger=None):
    """Read the complete policy for each new connection; any error denies it."""
    logger = logger if logger is not None else logging.getLogger('logsrv')
    if path is None:
        path = os.environ.get('PYKMS_ALLOWLIST_PATH', str(DEFAULT_PATH))
    try:
        ip = ipaddress.ip_address(client_address[0].split('%', 1)[0])
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        networks = []
        with open(path, encoding='utf-8-sig') as policy:
            for line in policy:
                entry = line.split('#', 1)[0].strip()
                if not entry:
                    continue
                # Reject host bits rather than silently expanding the allowed range.
                network = ipaddress.ip_network(entry, strict=True)
                if network.version == 6 and network.subnet_of(MAPPED_NETWORK):
                    network = ipaddress.IPv4Network(
                        (network.network_address.ipv4_mapped, network.prefixlen - 96))
                networks.append(network)
        allowed = any(ip in network for network in networks)
    except (OSError, ValueError, TypeError, IndexError) as error:
        logger.warning('IP allowlist unavailable or invalid; connection denied: %s', error)
        return False
    if not allowed:
        logger.info('IP allowlist denied connection from %s', ip)
    return allowed
