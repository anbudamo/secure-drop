from file_encryption import encrypt_file, decrypt_file
from Crypto.Random import get_random_bytes
import os

# Generate a random 32-byte AES-256 encryption key
key = get_random_bytes(32)

# Create a sample file containing test data
with open("original.txt", "w") as file:
    file.write("SecureDrop encryption test")

# Encrypt the original file using the generated key
encrypt_file("original.txt", "encrypted.bin", key)

print("Encryption successful")

# Decrypt the encrypted file using the same key
decrypt_file("encrypted.bin", "decrypted.txt", key)

print("Decryption successful")

# Open the original file and read its contents
with open("original.txt", "rb") as file:
    original_data = file.read()

# Open the decrypted file and read its contents
with open("decrypted.txt", "rb") as file:
    decrypted_data = file.read()

# Check whether both files contain identical data
if original_data == decrypted_data:
    print("PASS: Both files are identical")
else:
    print("FAIL: Files do not match")
# Generate a different random encryption key
wrong_key = get_random_bytes(32)

# Attempt to decrypt using the incorrect key
try:
    decrypt_file("encrypted.bin", "wrong_key.txt", wrong_key)

    # If decryption succeeds, something is wrong
    print("FAIL: Incorrect key was accepted")

except ValueError:
    # The authentication tag should fail verification
    print("PASS: Incorrect key was rejected")
# Open the encrypted test file
with open("encrypted.bin", "rb") as file:

    # Store the encrypted data in a modifiable bytearray
    modified_data = bytearray(file.read())

# Modify the first byte of the ciphertext
modified_data[12] ^= 1

# Save the modified data in a separate test file
with open("modified.bin", "wb") as file:
    file.write(modified_data)

# Attempt to decrypt the modified file
try:
    decrypt_file("modified.bin", "modified_output.txt", key)

    print("FAIL: Modified file was accepted")

except ValueError:
    print("PASS: Modified file was rejected")
# Create a 10 MB test file containing random bytes
with open("large_original.bin", "xb") as file:

    # Write 1 MB of random data ten times
    for i in range(10):
        file.write(get_random_bytes(1024 * 1024))

# Encrypt the large file
encrypt_file("large_original.bin", "large_encrypted.bin", key)

# Decrypt the large file
decrypt_file("large_encrypted.bin", "large_decrypted.bin", key)

# Read the original file
with open("large_original.bin", "rb") as file:
    original_data = file.read()

# Read the decrypted file
with open("large_decrypted.bin", "rb") as file:
    decrypted_data = file.read()

# Verify that the files contain identical data
if original_data == decrypted_data:
    print("PASS: Large file encryption and decryption")
else:
    print("FAIL: Large files do not match")
# Create an empty file
with open("empty_original.txt", "xb") as file:
    pass

# Encrypt the empty file
encrypt_file("empty_original.txt", "empty_encrypted.bin", key)

# Decrypt the empty file
decrypt_file("empty_encrypted.bin", "empty_decrypted.txt", key)

# Verify that the decrypted file is still empty
with open("empty_decrypted.txt", "rb") as file:
    if file.read() == b"":
        print("PASS: Empty file encryption and decryption")
    else:
        print("FAIL: Empty file test")
# Read the encrypted test file
with open("encrypted.bin", "rb") as file:
    truncated_data = file.read()

# Remove the last byte from the encrypted file
truncated_data = truncated_data[:-1]

# Save the incomplete encrypted file
with open("truncated.bin", "wb") as file:
    file.write(truncated_data)

# Attempt to decrypt the incomplete file
try:
    decrypt_file("truncated.bin", "truncated_output.txt", key)
    print("FAIL: Truncated file was accepted")

except ValueError:
    print("PASS: Truncated file was rejected")
# Encrypt the same original file again using the same key
encrypt_file("original.txt", "second_encrypted.bin", key)

# Read the first encrypted file
with open("encrypted.bin", "rb") as file:
    first_encrypted = file.read()

# Read the second encrypted file
with open("second_encrypted.bin", "rb") as file:
    second_encrypted = file.read()

# Compare the first 12 bytes containing the nonces
if first_encrypted[:12] != second_encrypted[:12]:
    print("PASS: Different nonces generated")
else:
    print("FAIL: Nonces are identical")

# Compare the encrypted file contents
if first_encrypted[12:-16] != second_encrypted[12:-16]:
    print("PASS: Different ciphertext generated")
else:
    print("FAIL: Ciphertext is identical")
# Attempt to overwrite an existing encrypted file
try:
    encrypt_file("original.txt", "encrypted.bin", key)
    print("FAIL: Existing encrypted file was overwritten")

except FileExistsError:
    print("PASS: Encrypted file overwrite prevented")

# Attempt to overwrite an existing decrypted file
try:
    decrypt_file("encrypted.bin", "decrypted.txt", key)
    print("FAIL: Existing decrypted file was overwritten")

except FileExistsError:
    print("PASS: Decrypted file overwrite prevented")
# Attempt to encrypt a nonexistent file
try:
    encrypt_file("nonexistent.txt", "missing_encrypted.bin", key)
    print("FAIL: Missing original file was accepted")

except FileNotFoundError:
    print("PASS: Missing original file detected")

# Attempt to decrypt a nonexistent file
try:
    decrypt_file("nonexistent.bin", "missing_decrypted.txt", key)
    print("FAIL: Missing encrypted file was accepted")

except FileNotFoundError:
    print("PASS: Missing encrypted file detected")
# List the output files that should never have been created
failed_outputs = [
    "wrong_key.txt",
    "modified_output.txt",
    "truncated_output.txt"
]

# Check each failed decryption output
for filename in failed_outputs:

    # Make sure no unauthenticated output file exists
    if os.path.exists(filename):
        print(f"FAIL: {filename} was created")
    else:
        print(f"PASS: {filename} was not created")