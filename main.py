from user_login import login, USER_FILE
from user_reg import register
from secureDropShell import secure_drop_shell
from networking import start_networking, stop_networking
from add_contacts import get_user_profile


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
    cert_file = "tls/peer1.crt"
    key_file = "tls/peer1_key.pem"
    ca_file = "tls/ca.crt"
    start_networking(profile, cert_file, key_file, ca_file)
    try:
        secure_drop_shell(cookie)
    finally:
        stop_networking()
        
if __name__ == "__main__":
    main()
    
    
