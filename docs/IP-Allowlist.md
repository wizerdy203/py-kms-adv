# Source IP allowlist

The fork denies all new service connections by default. A listener address
(e.g. 0.0.0.0 or ::) does not grant permission to a client.

Copy `py-kms/allowlist.example.txt` to `py-kms/allowlist.txt` and enter the
actual source IPs for your authorized test systems. One IP address or canonical
CIDR per line. Blank lines and # comments are ignored. IPv4, IPv6, and
IPv4-mapped IPv6 are supported. A CIDR with host bits set is rejected.
Loopback is NOT implicitly allowed. A missing, unreadable, empty, or invalid
file denies every new connection, including previously listed addresses.

Set `PYKMS_ALLOWLIST_PATH` to override the default path. The file is read
for each new TCP connection, so no process restart is required for edits.
Already accepted connections are not rechecked or disconnected. Prefer atomic
file replacement instead of in-place edits.

## Containers

For either Docker image, mount a dedicated configuration directory read-only
and set the environment variable:

```yaml
environment:
  PYKMS_ALLOWLIST_PATH: /config/allowlist.txt
volumes:
  - ./config:/config:ro
```

Create the host-side config directory and file first. The container's runtime
UID must be able to read the file and traverse the directory. Mount the
directory instead of a single file so atomic replacement is visible to the
container. Do not commit real IPs or bake them into an image.

The check uses the actual TCP peer address, which may differ from a device's
address when NAT, a proxy, or VPN gateway is involved. It is not identity
authentication. IPv6 scope IDs are not used for interface-specific rules.
The TCP handshake can still succeed for denied peers; the handler is not
invoked. Existing TCP-only health checks measure listener availability, not
authorization. Use network firewall rules as an additional protection layer.

The Flask Web UI is outside this policy; restrict its network access separately.
The policy does not change protocol handling or grant software licenses.

## Tests

Run `python3 -m unittest discover -s tests -v` from the repository root.
