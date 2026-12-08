import socket
import json
import threading
import re
import os
from time import sleep

### set up udp socket
broadcast_ip = '255.255.255.255'  # broadcast address
server_ip = '0.0.0.0'  # listen on all interfaces
udp_server_port = 9999

udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp_socket.bind((server_ip, udp_server_port))
# set broadcast mode for socket options
udp_socket.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
# set communication timeout (seconds)
udp_socket.settimeout(2)

def create_tcp_socket(server_ip, server_port):
    tcp_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp_socket.bind((server_ip, server_port))

    tcp_socket.listen(10)  # listen for a maximum of 10 connections
    tcp_socket.settimeout(2)

    return tcp_socket

server_ip = '0.0.0.0'  # listen on all interfaces
tcp_server_port = 10000
tcp_socket = create_tcp_socket(server_ip, tcp_server_port)

buffer_lock = threading.Lock()
buffer = []
pending_transfer = None
transfer_accepted = False
Transfer_event = threading.Event()
transfer_lock = threading.Lock()
def register():
    while True:
        # get input data from user
        name = input("Enter full name: ").strip().lower()
        email = input("Enter email address: ").strip().lower()

        # input validation 
        if not name or not email:
            print("All fields are required to register")
            continue

        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            print("Invalid email address")
            continue

        # creat dictionary containing user info
        user_data = {
                "name": name,
                "email": email,
                "contacts": []
                }

        print("User Registered.")
        return user_data

def discover_contacts():
    # broadcast to clients 
    data = {
        "type": "discovery", 
        "name": user_data['name'],
        "email": user_data['email']
        }
    udp_socket.sendto(json.dumps(data).encode("utf-8"), (broadcast_ip, udp_server_port))

    sleep(1)

    contacts = []
    with buffer_lock:
        contacts = buffer.copy()
        buffer.clear()

    return contacts


def list_contacts():
    print("The following contacts are online:")

    contacts = discover_contacts()

    for contact in contacts:
        print(f"* {contact['name']}: <{contact['email']}>")

def add_contact():
    while True:
        # get full name and email address
        full_name = input("Enter Full Name: ").strip().lower()
        email = input("Enter Email Address: ").strip().lower()

        # inputs are required
        if not full_name or not email:
            print("Full Name and Email Address required to add a contact")
            continue 

        # add new contact to user's data
        user_data['contacts'].append({'full_name': full_name, 'email': email})

        print("Contact Added.")
        return 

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

    # tcp client send
    try:
        client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        with client_socket:
            client_socket.settimeout(2)
            client_socket.connect((target['ip'], tcp_server_port))
            file_info = {
                "filename": os.path.basename(file_path),
                "file_size": os.path.getsize(file_path)
            }
            # Convert file information into bytes
            metadata = json.dumps(file_info).encode("utf-8")

            # Send the length of the metadata
            client_socket.sendall(len(metadata).to_bytes(4, "big"))

            # Send the metadata
            client_socket.sendall(metadata)
            client_socket.settimeout(60)
            response = receive_exact(client_socket, 1)
            if response != b"Y":
                print("File transfer rejected")
                return
            client_socket.settimeout(2)
            print("File transfer accepted")
            with open(file_path, "rb") as file:
                while True:
                    chunk = file.read(4096)
                    if not chunk:
                        break
                    client_socket.sendall(chunk)
            confirmation = receive_exact(client_socket, 1)
            if confirmation == b"5":
                print("file transfer successful")
            else:
                print("File transfer failed")
    except socket.timeout:
        print("File transfer timed out")
    except ConnectionError as e:
        print(f"connection failed: {e}")
    except OSError as e:
        print(f"File transfer failed: {e}")
def secure_drop_shell():
    global transfer_accepted
    print('type "help" for commands') #help command
    print('  "add" -> Add a contact')
    print('  "list" -> List online contacts')
    print('  "send" -> Send a file')
    print('  "accept" -> Accept incoming file')
    print('  "reject" -> Reject incoming file')

    while True:
        command = input("secure_drop> ").strip().lower() # reads command with secure_drop> format
        if command == "help": #if help is the command print comands
            print('  "exit" -> Exit Securedrop')
        elif command == "exit": # if exit end program
            print("Exiting SecureDrop.")
            break
        elif command == "add": # if add command
            add_contact()
            continue
        elif command == "list": # if list command
            list_contacts()
            continue
        elif command == "send":
            send()
        elif command in ("accept", "reject"):
            with transfer_lock:
                if pending_transfer is None:
                    print("There is no pending file transfer.")
                elif Transfer_event.is_set():
                    print("Decesion already submitted")
                else:
                    transfer_accepted = command == "accept"
                    Transfer_event.set()
                    print(f"File transfer {command}ed.")
        
        elif command == "":# if blank continue running
            continue
        else:# if any other input print error message
            print("Unkwon command. type 'help' for commands")


def listen(stop_event):
    print(f'UDP server is running on {server_ip}:{udp_server_port}')
    while not stop_event.is_set():
        try:
            raw_data, client_address = udp_socket.recvfrom(1024)
            data = json.loads(raw_data.decode('utf-8'))

            if user_data['name'] == data['name'] and user_data['email'] == data['email']:
                continue

            if data['type'] == "discovery":
                for contact in user_data['contacts']:
                    if contact['full_name'] == data['name'] and contact['email'] == data['email']:
                        response = {
                            'type': 'response',
                            'name': user_data['name'],
                            'email': user_data['email']
                        }
                        # print(f'Received broadcast from {client_address}')
                        udp_socket.sendto(json.dumps(response).encode("utf-8"), client_address)
                        break
                    
            elif data['type'] == "response":
                for contact in user_data['contacts']:
                    if contact['full_name'] == data['name'] and contact['email'] == data['email']:
                        with buffer_lock:
                            buffer.append({'name': data['name'], 'email': data['email'], 'ip': client_address[0]}) 
                        break
                    
        except socket.timeout:
            continue

    return 

def listen_tcp(stop_event):
    global pending_transfer, transfer_accepted
    print(f'TCP server is running on {server_ip}:{tcp_server_port}')
    while not stop_event.is_set():
        try:
            client_socket, client_address = tcp_socket.accept()

            with client_socket:
                client_socket.settimeout(2)
                metadata_length = int.from_bytes(receive_exact(client_socket, 4), "big")
                if not 0 < metadata_length <= 4096:
                    raise ValueError("Invalid metadata length")
                metadata = receive_exact(client_socket, metadata_length)
                file_info = json.loads(metadata.decode("utf-8"))
                filename = file_info["filename"]
                file_size = file_info["file_size"]
                if not isinstance(filename, str) or not filename.strip():
                    raise ValueError("Invalid filename")
                if "/" in filename or "\\" in filename or filename in (".",".."):
                    raise ValueError("Invalid filename")
                if type(file_size) is not int or file_size < 0:
                    raise ValueError("Invalid file size")
                

                with transfer_lock:
                    Transfer_event.clear()
                    transfer_accepted = False
                    pending_transfer = file_info
                print(f"\nIncoming file: {filename}")
                print(f"File size: {file_size} bytes")
                print('  "accept" -> Accept incoming file')
                print('  "reject" -> Reject incoming file')
                Transfer_event.wait(timeout=55)
                with transfer_lock:
                    accepted = Transfer_event.is_set() and transfer_accepted
                    pending_transfer = None
                    Transfer_event.clear()
                if not accepted:
                    client_socket.sendall(b"N")
                    print("File Transfer rejected")
                    continue
                client_socket.sendall(b"Y")
                os.makedirs("received_files", exist_ok=True)
                save_path = os.path.join("received_files", filename)
                remaining_bytes = file_size
                with open(save_path, "xb") as f:
                    try:
                        while remaining_bytes > 0:
                            chunk = client_socket.recv(min(4096, remaining_bytes))
                            if not chunk: 
                                raise ConnectionError("Incomplete file transfer")
                            f.write(chunk)
                            remaining_bytes -= len(chunk)
                    except(OSError, ConnectionError):
                        f.close()
                        os.remove(save_path)
                        raise

                print("File data recieved")
                client_socket.sendall(b"5")
        except socket.timeout:
            continue
        except (ValueError, KeyError, TypeError, OSError) as e:
            print(f"File transfer fail: {e}")
            continue

user_data = register()      
#create function to transfer file

def receive_exact(client_socket, size):
    data = bytearray()

    while len(data) < size:
        chunk = client_socket.recv(size - len(data))

        if not chunk:
            raise ConnectionError("Connection closed before all data was received")

        data.extend(chunk)

    return bytes(data)

stop_event = threading.Event()
udp_thread = threading.Thread(target=listen, args=(stop_event,))
udp_thread.start()
tcp_thread = threading.Thread(target=listen_tcp, args=(stop_event,))
tcp_thread.start()

secure_drop_shell()

stop_event.set()
udp_thread.join()
tcp_thread.join()
udp_socket.close()
tcp_socket.close()
