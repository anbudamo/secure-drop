

import socket
import threading
import broadcast
from secure_connection import create_server_context, create_client_context


def start_networking(profile, cert_file, key_file, ca_file):
    global stop_event, udp_thread, tcp_thread

    # make the logged-in user's information available to broadcast.py
    broadcast.user_data = profile

    # create UDP socket for contact discovery
    broadcast.udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    broadcast.udp_socket.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    broadcast.udp_socket.bind((broadcast.server_ip, broadcast.udp_server_port))
    broadcast.udp_socket.settimeout(2)

    # create TCP socket for file transfers
    broadcast.tcp_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    broadcast.tcp_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    broadcast.tcp_socket.bind((broadcast.server_ip, broadcast.tcp_server_port))
    # Create the TLS server context for incoming connections
    broadcast.server_context = create_server_context(
        cert_file, key_file, ca_file
    )

    # Create the TLS client context for outgoing connections
    broadcast.client_context = create_client_context(
        cert_file, key_file, ca_file
    )
    broadcast.tcp_socket.listen(10)
    broadcast.tcp_socket.settimeout(2)

    # event used to stop both listener threads
    stop_event = threading.Event()

    # start UDP and TCP listeners.
    udp_thread = threading.Thread(target=broadcast.listen, args=(stop_event,))

    tcp_thread = threading.Thread(target=broadcast.listen_tcp, args=(stop_event,))

    udp_thread.start()
    tcp_thread.start()

    print("Networking started")


def stop_networking():
    global stop_event, udp_thread, tcp_thread

    if stop_event is None:
        return

    # tell both threads to stop
    stop_event.set()

    # wait for both threads to finish
    udp_thread.join()
    tcp_thread.join()

    # close sockets
    broadcast.udp_socket.close()
    broadcast.tcp_socket.close()

    broadcast.udp_socket = None
    broadcast.tcp_socket = None

    stop_event = None
    udp_thread = None
    tcp_thread = None

    print("Networking stopped")


stop_event = None
udp_thread = None
tcp_thread = None
