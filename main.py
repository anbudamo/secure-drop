from user_login import login, USER_FILE
from user_reg import register
from secureDropShell import secure_drop_shell
from networking import start_networking, stop_networking
from add_contacts import get_user_profile
from Crypto.Random import get_random_bytes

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

    key = get_random_bytes(32)
    start_networking(profile,key)
    try:
        secure_drop_shell(cookie, key)
    finally:
        stop_networking()
        
if __name__ == "__main__":
    main()
    
    
