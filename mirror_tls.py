"""Local development certificates for the host loopback and QEMU user networking."""
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import os
import ssl

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def initialize(directory, *, hostname="localhost", addresses=("127.0.0.1", "10.0.2.2"), days=30):
    """Create a dedicated test CA and a server leaf. Discard the issuing key."""
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    now = datetime.now(timezone.utc)
    issuer = ec.generate_private_key(ec.SECP256R1())
    server = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SrvrAppRepo local test CA")])
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    builder = (x509.CertificateBuilder().issuer_name(ca_name)
               .not_valid_before(now - timedelta(days=2)))
    ca = (builder.subject_name(ca_name).public_key(issuer.public_key())
          .serial_number(x509.random_serial_number()).not_valid_after(now + timedelta(days=365))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(issuer.public_key()), critical=False)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False),
                         critical=True)
          .sign(issuer, hashes.SHA256()))
    names = [x509.DNSName(hostname), *(x509.IPAddress(ipaddress.ip_address(ip)) for ip in addresses)]
    leaf = (builder.subject_name(leaf_name).public_key(server.public_key())
            .serial_number(x509.random_serial_number()).not_valid_after(now + timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.public_key()), critical=False)
            .add_extension(x509.SubjectAlternativeName(names), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(issuer, hashes.SHA256()))
    pem = serialization.Encoding.PEM
    with (directory / "server-key.pem").open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(server.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (directory / "server.pem").write_bytes(leaf.public_bytes(pem))
    public = ca.public_bytes(pem)
    (directory / "ca.pem").write_bytes(public)
    print("ca.pem SHA256", hashlib.sha256(public).hexdigest())


def context(directory):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(directory / "server.pem", directory / "server-key.pem")
    return tls
