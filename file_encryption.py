from Crypto.Cipher import AES  # Encrypt and decrypt file data
from Crypto.Random import get_random_bytes  # Generate secure random bytes
import os        # Handle file paths and file operations
import tempfile  # Create temporary files

def encrypt_file(file_path, output_path, key, metadata=b""):
    # Generate a random 12-byte nonce
    nonce = get_random_bytes(12)
    # Initialize the AES-GCM encryption cipher
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    # Open the original file for reading in binary mode
    cipher.update(metadata)
    with open(file_path, "rb") as file:
        # Create a new file to store the encrypted data
        with open(output_path, "xb") as encrypted_file:
            # Store the nonce at the beginning of the encrypted file
            encrypted_file.write(nonce)
            # Read the file until there is no more data
            while True:
                # Read up to 4096 bytes from the original file
                chunk = file.read(4096)
                # Stop when the end of the file is reached
                if not chunk:
                    break
                # Encrypt the current chunk
                encrypted_chunk = cipher.encrypt(chunk)
                # Write the encrypted chunk to the output file
                encrypted_file.write(encrypted_chunk)
            # Generate an authentication tag for the entire encrypted file
            tag = cipher.digest()
            # Store the authentication tag at the end of the encrypted file
            encrypted_file.write(tag)


def decrypt_file(file_path, output_path, key, metadata=b""):
    # Open the encrypted file in binary read mode
    with open(file_path, "rb") as encrypted_file:
        # Move to the end of the encrypted file
        encrypted_file.seek(0, 2)
        # Determine the total size of the encrypted file
        file_size = encrypted_file.tell()
        # Make sure the file contains at least a nonce and tag
        if file_size < 28:
            raise ValueError("Invalid encrypted file")
        # Return to the beginning of the file
        encrypted_file.seek(0)
        # Read the first 12 bytes containing the nonce
        nonce = encrypted_file.read(12)
        # Move to the last 16 bytes of the file
        encrypted_file.seek(-16, 2)
        # Read the authentication tag
        tag = encrypted_file.read(16)
        # Calculate the size of the encrypted file contents
        remaining_bytes = file_size - 28
        # Move back to the beginning of the ciphertext
        encrypted_file.seek(12)
        # Initialize the AES-GCM decryption cipher
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        # Create a temporary file to hold the unverified decrypted data
        cipher.update(metadata)
        with tempfile.TemporaryFile(mode="w+b") as decrypted_file:
             # Continue until all ciphertext has been decrypted
            while remaining_bytes > 0:
                # Read up to 4096 bytes without reading into the tag
                chunk = encrypted_file.read(min(4096, remaining_bytes))
                if not chunk: 
                    raise ValueError("Incomplete encrypted file")
                decrypted_chunk = cipher.decrypt(chunk)
                decrypted_file.write(decrypted_chunk)
                remaining_bytes -= len(chunk)
                # Verify that the encrypted data has not been modified
            cipher.verify(tag)
            decrypted_file.seek(0)
            with open(output_path, "xb") as output_file:
                while True:
                    chunk = decrypted_file.read(4096)
                    if not chunk:
                        break
                    output_file.write(chunk)

