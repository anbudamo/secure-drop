from add_contacts import add_contact, list_contacts, get_user_profile
import broadcast
from broadcast import respond_to_transfer, send, list_online_contacts
def secure_drop_shell(cookie):
    ##global transfer_accepted
    print('type "help" for commands') #help command
    print('  "add" -> Add a contact')
    print('  "list" -> List online contacts')
    print('  "send" -> Send a file')
    print('  "accept" -> Accept incoming file')
    print('  "reject" -> Reject incoming file')

    while True:
        command = input("secure_drop> ").strip().lower() # reads command with secure_drop> format
        if command == "help": #if help is the command print comands
            print('  "exit" -> Exit Securedrop')
        elif command == "exit": # if exit end program
            print("Exiting SecureDrop.")
            break
        elif command == "add": # if add command
            add_contact(cookie)
            profile = get_user_profile(cookie)
            if profile is not None:
                broadcast.user_data = profile
            continue
        elif command == "list": # if list command
            list_online_contacts()
            continue
        elif command == "send":
            send()
        elif command in ("accept", "reject"):
            respond_to_transfer(command == "accept")
        
        elif command == "":# if blank continue running
            continue
        else:# if any other input print error message
            print("Unkwon command. type 'help' for commands")
