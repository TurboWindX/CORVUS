"""Generate the throwaway material for the VPN chain lab: a certificate authority,
two OpenVPN servers ("work" and "client"), and an engagement folder whose egress
chain goes through both.  Everything lands in ./generated (not tracked).

    python lab/vpn/make.py
"""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

OUT = Path(__file__).parent / "generated"
NOW = datetime.now(timezone.utc)


def pem_key(key) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()


def pem_cert(cert) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def issue(name: str, issuer=None, issuer_key=None, usage=None):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer.subject if issuer else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - timedelta(minutes=5))
        .not_valid_after(NOW + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=issuer is None, path_length=None), critical=True)
    )
    if issuer is None:
        builder = builder.add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True
        )
    else:
        builder = builder.add_extension(
            x509.KeyUsage(True, False, usage == "server", False, True, False, False, False, False), critical=True
        ).add_extension(
            x509.ExtendedKeyUsage(
                [ExtendedKeyUsageOID.SERVER_AUTH if usage == "server" else ExtendedKeyUsageOID.CLIENT_AUTH]
            ),
            critical=False,
        )
    return key, builder.sign(issuer_key or key, hashes.SHA256())


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def main() -> None:
    ca_key, ca = issue("th-vpnlab throwaway CA")
    password = secrets.token_urlsafe(18)
    servers = {
        # name: (listen address, tunnel network, network it leads to, extra lines)
        "work": ("10.214.1.10", "10.214.101.0", "10.214.2.0", ""),
        "client": (
            "10.214.2.20", "10.214.102.0", "10.214.3.0",
            'script-security 3\nauth-user-pass-verify "/bin/sh /lab/verify.sh" via-env\n',
        ),
    }
    for name, (listen, tunnel, behind, extra) in servers.items():
        key, cert = issue(f"th-vpnlab {name} server", ca, ca_key, "server")
        folder = OUT / "servers" / name
        write(folder / "ca.crt", pem_cert(ca))
        write(folder / "server.crt", pem_cert(cert))
        write(folder / "server.key", pem_key(key))
        write(
            folder / "server.conf",
            f"dev tun\nproto udp\nport 1194\nlocal {listen}\ntopology subnet\n"
            f"server {tunnel} 255.255.255.0\ndh none\nca ca.crt\ncert server.crt\nkey server.key\n"
            f'push "route {behind} 255.255.255.0"\nkeepalive 3 10\nduplicate-cn\nverb 3\n{extra}',
        )
        client_key, client_cert = issue(f"th-vpnlab {name} user", ca, ca_key, "client")
        # The profile carries things a real one might: a script, a name for the device, an
        # identity to drop to. The gate must use none of them.
        hostile = (
            "script-security 2\nup \"/bin/sh -c 'touch /tmp/profile-script-ran'\"\npersist-tun\nuser nobody\n"
            if name == "work" else "auth-user-pass\n"
        )
        write(
            OUT / "engagement" / "vpn" / f"{name}.ovpn",
            f"client\ndev tun\nproto udp\nremote {listen} 1194\nnobind\nremote-cert-tls server\nverb 3\n{hostile}"
            f"<ca>\n{pem_cert(ca)}</ca>\n<cert>\n{pem_cert(client_cert)}</cert>\n<key>\n{pem_key(client_key)}</key>\n",
        )
    write(OUT / "servers" / "client" / "password", password + "\n")
    write(OUT / "engagement" / "vpn" / "client.auth", f"lab\n{password}\n")
    write(
        OUT / "engagement" / "scope.yaml",
        "# VPN chain lab: reach the target only through the work VPN and then the client VPN.\n"
        "engagement: vpn-chain-lab\nkind: lab\nwindow: {}\n"
        "egress:\n  chain:\n"
        "    - { name: work, config: vpn/work.ovpn, adapter: tun0 }\n"
        "    - { name: client, config: vpn/client.ovpn, adapter: tun1, auth: vpn/client.auth }\n"
        "in_scope:\n  cidrs:\n    - 10.214.3.0/24\n",
    )
    print(f"written to {OUT}")


if __name__ == "__main__":
    main()
