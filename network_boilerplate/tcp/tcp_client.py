import socket

# server_ip = '10.10.55.10'
server_ip = '0.0.0.0'
server_port = 9999

data = input("Enter a message: ").encode('utf-8')

tcp_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

tcp_socket.connect((server_ip, server_port))

tcp_socket.send(data)

data = tcp_socket.recv(1024)
print(f"Received from server: {data}")

tcp_socket.close()
