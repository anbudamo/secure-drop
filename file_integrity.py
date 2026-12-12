import hashlib
import hmac

# Calculate the SHA-256 hash of a file
def calculate_file_hash(file_path):
    # Create a SHA-256 hash object
    sha256 = hashlib.sha256()
    # Open the file in binary read mode
    with open(file_path, "rb") as file:
        while True:
            # Read 4096 bytes at a time
            chunk = file.read(4096)
            # Stop when the end of the file is reached
            if not chunk:
                break
            # Update the hash using the current chunk
            sha256.update(chunk)
    # Return the final hash as a hexadecimal string
    return sha256.hexdigest()

# Verify that a file matches the expected SHA-256 hash
def verify_file_hash(file_path, expected_hash):
    # Calculate the hash of the received file
    actual_hash = calculate_file_hash(file_path)
    # Compare the actual hash with the expected hash
    return hmac.compare_digest(actual_hash, expected_hash)

