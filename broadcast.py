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
        print(f'* {contact['name']}: <{contact['email']}>')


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
    file_path = input("Enter File Path: ").strip().lower()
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
    client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client_socket.settimeout(2)
    client_socket.connect((target['ip'], tcp_server_port))
    client_socket.sendall(b'hello')
    client_socket.close()

    return 

def secure_drop_shell():
    print('type "help" for commands') #help command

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
    print(f'TCP server is running on {server_ip}:{tcp_server_port}')
    while not stop_event.is_set():
        try:
            client_socket, client_address = tcp_socket.accept()
            chunks = []
            with client_socket:
                client_socket.settimeout(2)
                while True:
                    chunk = client_socket.recv(1024)
                    if not chunk:
                        break
                    chunks.append(chunk)

                raw_data = b"".join(chunks)
            # save to file
            with open("./data.txt", "wb") as f:
                f.write(raw_data)
        except socket.timeout:
            continue

user_data = register()

stop_event = threading.Event()
udp_thread = threading.Thread(target=listen, args=(stop_event,))
udp_thread.start()
tcp_thread = threading.Thread(target=listen_tcp, args=(stop_event,))
tcp_thread.start()

secure_drop_shell()

stop_event.set()
udp_thread.join()
udp_socket.close()
