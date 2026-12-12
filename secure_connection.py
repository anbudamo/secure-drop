import ssl
import socket
from hashlib import sha256
import subprocess
from pathlib import Path

def create_server_context(cert_file, key_file, ca_file):
    # Create a TLS server context
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    # Require TLS version 1.3 or newer
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    # Load this user's certificate and private key
    context.load_cert_chain(cert_file, key_file)
    # Load the trusted certificate authority
    context.load_verify_locations(cafile=ca_file)
    # Require the connecting user to provide a valid certificate
    context.verify_mode = ssl.CERT_REQUIRED
    return context

def create_client_context(cert_file, key_file, ca_file):
    # Create a TLS client context
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # Require TLS version 1.3 or newer
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    # Load this user's certificate and private key
    context.load_cert_chain(cert_file, key_file)
    # Load the trusted certificate authority
    context.load_verify_locations(cafile=ca_file)
    # Require a valid server certificate
    context.verify_mode = ssl.CERT_REQUIRED
    # Verify the expected server hostname
    context.check_hostname = True
    return context

def connect_to_peer(client_socket, context, peer_hostname):
    # Wrap the existing TCP socket with TLS
    secure_socket = context.wrap_socket(
        client_socket,
        server_hostname=peer_hostname
    )

    # Return the secure connection
    return secure_socket

def accept_secure_connection(client_socket, context):
    # Wrap the accepted TCP connection with TLS
    secure_socket = context.wrap_socket(
        client_socket,
        server_side=True
    )

    # Return the secure connection
    return secure_socket

def get_peer_hostname(secure_socket):
    # Retrieve the verified peer certificate
    certificate = secure_socket.getpeercert()

    # Find the DNS identity in the certificate
    for name_type, name in certificate.get("subjectAltName", ()):
        if name_type == "DNS":
            return name

    # Reject certificates without a DNS identity
    raise ValueError("Peer certificate has no DNS identity")

def get_tls_identity(email):
    # Generate a consistent identity from the user's email
    email = email.strip().lower()
    identity = sha256(email.encode("utf-8")).hexdigest()
    return identity[:32] + ".securedrop"

def generate_tls_credentials(email):
    # Create the TLS directory
    tls_dir = Path("tls")
    tls_dir.mkdir(exist_ok=True)

    # Generate the user's TLS identity
    identity = get_tls_identity(email)

    # Define the credential paths
    key_file = tls_dir / f"{identity}_key.pem"
    csr_file = tls_dir / f"{identity}.csr"
    cert_file = tls_dir / f"{identity}.crt"

    # Generate the user's private key
    if not key_file.exists():
        subprocess.run([
            "openssl", "genpkey",
            "-algorithm", "RSA",
            "-out", str(key_file),
            "-pkeyopt", "rsa_keygen_bits:2048"
        ], check=True, capture_output=True)

    # Generate the certificate signing request
    if not cert_file.exists():
        subprocess.run([
            "openssl", "req", "-new",
            "-key", str(key_file),
            "-out", str(csr_file),
            "-subj", f"/CN={identity}",
            "-addext", f"subjectAltName=DNS:{identity}"
        ], check=True)

    return key_file, csr_file, cert_file