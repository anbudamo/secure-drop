
import socket
import json
import threading
import os
import secrets
from time import sleep
import tempfile
from file_integrity import calculate_file_hash, verify_file_hash
from secure_connection import (
    connect_to_peer,
    accept_secure_connection,
    get_peer_hostname, 
    get_tls_identity
)
# Network configuration
broadcast_ip = "255.255.255.255"
server_ip = "0.0.0.0"
udp_server_port = 9999
tcp_server_port = 10000

# sockets are created by networking.py when the application starts
udp_socket = None
tcp_socket = None
# TLS contexts supplied by networking.py
server_context = None
client_context = None
# user information is supplied by networking.py after login
user_data = None

# shared transfer state
buffer_lock = threading.Lock()
buffer = []
discovery_nonce = None
pending_transfer = None
transfer_accepted = False
Transfer_event = threading.Event()
transfer_lock = threading.Lock()


def verify_discovered_peer(ip_address):
    # Check each saved contact
    for contact in user_data["contacts"]:
        # Generate the expected certificate identity
        peer_hostname = get_tls_identity(contact["email"])
        try:
            # Create a TCP connection
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp_client:
                # Set connection timeout
                tcp_client.settimeout(2)
                # Connect to the discovered IP address
                tcp_client.connect((ip_address, tcp_server_port))
                # Authenticate the peer through mutual TLS
                with connect_to_peer(
                    tcp_client, client_context, peer_hostname
                ) as client_socket:
                    # Identify this connection as discovery
                    client_socket.sendall(b"D")
                    # Check whether the peer also has us saved
                    response = receive_exact(client_socket, 1)
                    if response == b"Y":
                        # Return the verified contact
                        return {
                            "name": contact["full_name"],
                            "email": contact["email"],
                            "ip": ip_address
                        }
        except (OSError, ValueError) as e:
            print(f"Discovery authentication failed: {e}")
            continue
    # No trusted mutual contact was found
    return None


def discover_contacts():
    global discovery_nonce
    # Generate a fresh discovery nonce
    with buffer_lock:
        buffer.clear()
        discovery_nonce = secrets.token_hex(16)
    # Create an anonymous discovery request
    data = {
        "type": "discovery",
        "nonce": discovery_nonce
    }
    # Broadcast the discovery request
    udp_socket.sendto(
        json.dumps(data).encode("utf-8"),
        (broadcast_ip, udp_server_port)
    )
    # Allow time for discovery responses
    sleep(3)
    # Retrieve potential peers
    with buffer_lock:
        peers = buffer.copy()
        print(f"Discovered peers: {peers}")
        buffer.clear()
        discovery_nonce = None
    # Store authenticated mutual contacts
    contacts = []
    # Verify each discovered peer
    for peer in peers:
        verified_contact = verify_discovered_peer(peer["ip"])
        if verified_contact is not None:
            contacts.append(verified_contact)
    return contacts


def list_online_contacts():
    print("The following contacts are online:")

    contacts = discover_contacts()

    for contact in contacts:
        print(f"* {contact['name']}: <{contact['email']}>")

def prepare_file(file_path):
    # Calculate the SHA-256 hash of the original file
    file_hash = calculate_file_hash(file_path)
    # Create the file metadata
    file_info = {
        "filename": os.path.basename(file_path),
        "file_size": os.path.getsize(file_path),
        "file_hash": file_hash
    }
    return file_info


def send_file(client_socket, file_path):
    # Open the original file in binary mode
    with open(file_path, "rb") as file:
        # Read the file in 4096-byte chunks
        while True:
            chunk = file.read(4096)
            # Stop when the entire file has been read
            if not chunk:
                break
            # Send the chunk through the encrypted TLS connection
            client_socket.sendall(chunk)

def receive_file(client_socket, save_path, file_size):
    # Validate the expected file size
    if type(file_size) is not int or file_size < 0:
        raise ValueError("Invalid file size")
    # Track how many bytes remain
    remaining = file_size
    # Create the temporary file without overwriting
    with open(save_path, "xb") as file:
        while remaining > 0:
            # Receive up to 4096 bytes through TLS
            chunk = client_socket.recv(min(4096, remaining))
            # Detect an interrupted transfer
            if not chunk:
                raise ConnectionError("Incomplete file transfer")
            # Write the received bytes
            file.write(chunk)
            # Update the remaining byte count
            remaining -= len(chunk)

def send():
    # get email
    email = input("Enter Email: ").strip().lower()
    # validate email
    if not email:
        print("Email entered is invalid")
        return
    # get file path
    file_path = input("Enter File Path: ").strip()
    # validate file path
    if not os.path.isfile(file_path):
        print("File path entered is invalid")
        return

    target = None
    contacts = discover_contacts()
    for contact in contacts:
        if contact['email'] == email:
            target = contact
    if target == None:
        print("Email entered was not associated with a mutual contact")
        return

    try:
        # Create a TCP socket
        tcp_client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        with tcp_client:
            tcp_client.settimeout(5)
            # Connect to the receiving user
            tcp_client.connect((target["ip"], tcp_server_port))
            # Temporary certificate identity for testing
            peer_hostname = get_tls_identity(email)
            # Establish the TLS connection
            with connect_to_peer(tcp_client, client_context, peer_hostname) as client_socket:
                print("Secure connection:", client_socket.version())
                client_socket.sendall(b"F")
                # Prepare the original file metadata
                file_info = prepare_file(file_path)
                # Convert metadata into bytes
                metadata = json.dumps(file_info, sort_keys=True).encode("utf-8")
                # Send the metadata length
                client_socket.sendall(len(metadata).to_bytes(4, "big"))
                # Send the metadata through TLS
                client_socket.sendall(metadata)
                # Wait for the receiver to accept or reject
                client_socket.settimeout(60)
                response = receive_exact(client_socket, 1)
                if response != b"Y":
                    print("File transfer rejected")
                    return
                print("File transfer accepted")
                # Send the original file through TLS
                send_file(client_socket, file_path)
                # Wait for integrity verification confirmation
                confirmation = receive_exact(client_socket, 1)
                if confirmation == b"5":
                    print("File transfer successful")
                else:
                    print("File transfer failed")
    except socket.timeout:
        print("File transfer timed out")
    except ConnectionError as e:
        print(f"Connection failed: {e}")
    except (OSError, ValueError) as e:
        print(f"File transfer failed: {e}")
        
def respond_to_transfer(accept):
    global transfer_accepted

    with transfer_lock:
        if pending_transfer is None:
            print("There is no pending file transfer.")
            return

        if Transfer_event.is_set():
            print("Decision already submitted.")
            return

        transfer_accepted = accept
        Transfer_event.set()

    print("File transfer decision submitted.")

def listen(stop_event):
    print(f"UDP server is running on {server_ip}:{udp_server_port}")
    while not stop_event.is_set():
        try:
            raw_data, client_address = udp_socket.recvfrom(1024)
            data = json.loads(raw_data.decode("utf-8"))
            # Make sure the message is a dictionary
            if not isinstance(data, dict):
                continue
            # Retrieve the discovery nonce
            nonce = data.get("nonce")
            # Validate the nonce
            if not isinstance(nonce, str) or len(nonce) != 32:
                continue
            # Handle incoming discovery requests
            if data.get("type") == "discovery":
                # Ignore our own discovery request
                if nonce == discovery_nonce:
                    continue
                # Send an anonymous response
                response = {
                    "type": "response",
                    "nonce": nonce
                }
                udp_socket.sendto(json.dumps(response).encode("utf-8"),client_address)
            # Handle incoming discovery responses
            elif data.get("type") == "response":
                with buffer_lock:
                    # Only accept responses for the active discovery request
                    if discovery_nonce is None or nonce != discovery_nonce:
                        continue
                    # Save the potential peer's IP address
                    peer = {"ip": client_address[0]}
                      # Prevent duplicate entries
                    if peer not in buffer:
                        buffer.append(peer)
        except socket.timeout:
            continue
        except (ValueError, TypeError, OSError):
            continue

def listen_tcp(stop_event):
    global pending_transfer, transfer_accepted
    print(f'TCP server is running on {server_ip}:{tcp_server_port}')
    while not stop_event.is_set():
        try:
            # Accept the incoming TCP connection
            tcp_client, client_address = tcp_socket.accept()
            with tcp_client:
                # Set the TLS handshake timeout
                tcp_client.settimeout(5)
                # Wrap the TCP connection with TLS
                with accept_secure_connection(tcp_client, server_context) as client_socket:
                    # Retrieve the authenticated certificate identity
                    peer_hostname = get_peer_hostname(client_socket)
                    authenticated_contact = None
                    for contact in user_data["contacts"]:
                        if get_tls_identity(contact["email"]) ==peer_hostname:
                            authenticated_contact = contact
                            break
                    if authenticated_contact is None:
                        raise ValueError("sender is not a trusted contact")
                    client_socket.settimeout(2)
                    connection_type = receive_exact(client_socket,1)
                    if connection_type == b"D":
                        client_socket.sendall(b"Y")
                        continue
                    if connection_type != b"F":
                        raise ValueError("Invalid Connection type")
                    print("Authenticated sender:", authenticated_contact["email"])
                    print("Secure connection:", client_socket.version())
                    client_socket.settimeout(2)
                    # Receive the length of the metadata
                    metadata_length = int.from_bytes(receive_exact(client_socket, 4), "big")
                    # Validate the metadata length
                    if not 0 < metadata_length <= 4096:
                        raise ValueError("Invalid metadata length")
                    # Receive and decode the metadata
                    metadata = receive_exact(client_socket, metadata_length)
                    file_info = json.loads(metadata.decode("utf-8"))
                    # Extract file information
                    filename = file_info["filename"]
                    file_size = file_info["file_size"]
                    file_hash = file_info["file_hash"]
                    # Validate the filename
                    if not isinstance(filename, str) or not filename.strip():
                        raise ValueError("Invalid filename")
                    if (
                        "/" in filename
                        or "\\" in filename
                        or ":" in filename
                        or filename in (".", "..")
                    ):
                        raise ValueError("Invalid filename")
                    # Validate the encrypted file size
                    if type(file_size) is not int or file_size < 0:
                        raise ValueError("Invalid file size")
                    # Validate the SHA-256 hash
                    if not isinstance(file_hash, str) or len(file_hash) != 64:
                        raise ValueError("Invalid file hash")
                    if any(char not in "0123456789abcdef" for char in file_hash):
                        raise ValueError("Invalid file hash")
                    # Set the pending file transfer
                    with transfer_lock:
                        Transfer_event.clear()
                        transfer_accepted = False
                        pending_transfer = file_info
                    # Display the incoming transfer
                    print(f"\nIncoming file: {filename}")
                    print(f"File size: {file_size} bytes")
                    print('  "accept" -> Accept incoming file')
                    print('  "reject" -> Reject incoming file')
                    # Wait for the user's decision
                    Transfer_event.wait(timeout=55)
                    with transfer_lock:
                        accepted = (
                            Transfer_event.is_set()
                            and transfer_accepted
                        )
                        pending_transfer = None
                        Transfer_event.clear()
                    # Reject the transfer if not accepted
                    if not accepted:
                        client_socket.sendall(b"N")
                        print("File transfer rejected")
                        continue
                    # Send acceptance through TLS
                    client_socket.sendall(b"Y")
                    client_socket.settimeout(60)
                    # Create the received files directory
                    os.makedirs("received_files", exist_ok=True)
                    # Set the final file destination
                    save_path = os.path.join("received_files", filename)
                    # Create a temporary directory for verification
                    with tempfile.TemporaryDirectory(dir="received_files") as temp_dir:
                        temp_path = os.path.join(
                            temp_dir, "received.bin"
                        )
                        # Receive and decrypt the file
                        receive_file(client_socket,temp_path,file_size)
                        # Verify the SHA-256 hash
                        if not verify_file_hash(temp_path, file_hash):
                            raise ValueError("File integrity verification failed")
                        # Save the verified file without overwriting
                        os.link(temp_path, save_path)
                    # Confirm successful transfer through TLS
                    print("File integrity verified")
                    print("File received successfully")
                    client_socket.sendall(b"5")
        except socket.timeout:
            continue
        except (ValueError, KeyError, TypeError, OSError) as e:
            print(f"File transfer failed: {e}")
            continue
#user_data = register()      
#create function to transfer file

def receive_exact(client_socket, size):
    data = bytearray()

    while len(data) < size:
        chunk = client_socket.recv(size - len(data))

        if not chunk:
            raise ConnectionError("Connection closed before all data was received")

        data.extend(chunk)

    return bytes(data)