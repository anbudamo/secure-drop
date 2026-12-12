# Bryce Greene nov 1
# simulated sertificate authority for SecureDrop
# in a real deployment this would be a separate server.
# clients assume it's trusted
# testing pushing changes

import json
import time
from pathlib import Path
from Crypto.PublicKey import RSA
from Crypto.Signature import pss
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes
import subprocess
from secure_connection import get_tls_identity
CA_DIR = Path("ca")
CA_KEY_FILE = CA_DIR / "ca_private.pem"
CA_PUB_FILE = CA_DIR / "ca_public.pem"
CERT_LIFETIME = 365 * 24 * 3600  # one year in seconds
TLS_CA_CERT = Path("tls/ca.crt")
TLS_CA_KEY = Path("tls/ca_key.pem")
# helper function to convert python obj to json string
def _canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
 
# loads the CA keypair, generating it if none exists
def _load_ca_key():
    if not CA_KEY_FILE.exists():
        CA_DIR.mkdir(parents=True, exist_ok=True)
        key = RSA.generate(2048)
        CA_KEY_FILE.write_bytes(key.export_key())
        CA_PUB_FILE.write_bytes(key.publickey().export_key())
        return key
    return RSA.import_key(CA_KEY_FILE.read_bytes())
 
# CA binds name and email to public key and signs it
def issue_certificate(name, email, publicKeyPem):
    caKey = _load_ca_key()
    now = int(time.time())
    cert = {
        # unique identifier for cert
        "serial": get_random_bytes(8).hex(),
        "issuer": "simulated CA for SecureDrop",
        "name": name,
        "email": email,
        "public_key": publicKeyPem,
        # active for:
        "not_before": now,
        "not_after": now + CERT_LIFETIME,
    }
    # sign it by passing in CA private key
    signature = pss.new(caKey).sign(SHA256.new(_canonical(cert)))
    return {"cert": cert, "signature": signature.hex()}
 
#
def verify_certificate(signed_cert):
   try: 
        cert = signed_cert["cert"]
        signature = bytes.fromhex(signed_cert["signature"])
        required_fields = {
             "serial",
             "issuer",
             "name",
             "email",
             "public_key",
             "not_before",
             "not_after"
        }
        if not isinstance(cert, dict):
             return False
        if not required_fields.issubset(cert.keys()):
             return False
        if cert["issuer"] != "simulated CA for SecureDrop":
             return False
        if not isinstance(cert["not_before"], int):
             return False
        if not isinstance(cert["not_after"], int):
             return False
        current_time = int(time.time())
        if current_time < cert["not_before"]:
             return False
        if current_time > cert["not_after"]:
             return False
        ca_public_key = RSA.import_key(CA_PUB_FILE.read_bytes())
        certificate_hash = SHA256.new(_canonical(cert))
        verifier = pss.new(ca_public_key)
        verifier.verify(certificate_hash, signature)
        return True
   except(KeyError, TypeError, ValueError, FileNotFoundError):
        return False

# for testing
if __name__ == "__main__":
        ca_key = _load_ca_key()
        print("ca initialized")
def initialize_tls_ca():
    # Create the TLS directory if it does not exist
    TLS_CA_CERT.parent.mkdir(parents=True, exist_ok=True)

    # Reuse the existing CA if both files exist
    if TLS_CA_CERT.exists() and TLS_CA_KEY.exists():
        return

    # Do not overwrite an incomplete CA
    if TLS_CA_CERT.exists() or TLS_CA_KEY.exists():
        raise RuntimeError("Incomplete TLS CA configuration")

    # Generate the simulated CA certificate and private key
    subprocess.run([
        "openssl", "req",
        "-x509",
        "-newkey", "rsa:2048",
        "-keyout", str(TLS_CA_KEY),
        "-out", str(TLS_CA_CERT),
        "-days", "365",
        "-sha256",
        "-nodes",
        "-subj", "/CN=SecureDrop CA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign"
    ], check=True)

    print("TLS Certificate Authority initialized.")

def issue_tls_certificate(verified_email, csr_file, cert_file):
    initialize_tls_ca()
    indentity = get_tls_identity(verified_email)
    # Generate the verified user's TLS identity
    identity = get_tls_identity(verified_email)

    # Define the certificate security requirements
    extensions = Path(cert_file).with_suffix(".ext")

    extensions.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth,clientAuth\n"
        f"subjectAltName=DNS:{identity}\n"
    )

    try:
        # Sign the user's certificate using the trusted CA
        subprocess.run([
            "openssl", "x509", "-req",
            "-in", str(csr_file),
            "-CA", str(TLS_CA_CERT),
            "-CAkey", str(TLS_CA_KEY),
            "-CAcreateserial",
            "-out", str(cert_file),
            "-days", "365",
            "-sha256",
            "-extfile", str(extensions)
        ], check=True, capture_output=True)

    finally:
        # Remove the temporary extensions file
        extensions.unlink(missing_ok=True)

    return cert_file

