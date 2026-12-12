from user_login import login, USER_FILE
from user_reg import register
from secureDropShell import secure_drop_shell
from networking import start_networking, stop_networking
from add_contacts import get_user_profile
from secure_connection import get_tls_identity

def main():
    if not USER_FILE.exists():
        print("No users are registered with this client")
        while(True):
            choice = input("do you want to register a new user (y/n)? "
                           ).strip().lower()
        
            if choice == "y":
                register()
                return
            elif choice == "n":
                print("Exiting SecureDrop.")
                return
                
            else:
                print("Invalid choice. Please enter y or n.")
                continue

    else:
        result = login()
        
    if not result:
        print("Login failed")
        return
        
    cookie, private_key = result
    profile = get_user_profile(cookie)

    if profile is None:
        return
    email = profile["email"]
    identity = get_tls_identity(email)
    cert_file = f"tls/{identity}.crt"
    key_file = f"tls/{identity}_key.pem"
    ca_file = "tls/ca.crt"
    start_networking(profile, cert_file, key_file, ca_file)
    try:
        secure_drop_shell(cookie)
    finally:
        stop_networking()
        
if __name__ == "__main__":
    main()
    
    
