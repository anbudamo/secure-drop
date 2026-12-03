from user_login import login, USER_FILE
from user_reg import register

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
        login()
        
if __name__ == "__main__":
    main()
    
    
