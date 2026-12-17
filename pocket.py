from cryptography.fernet import Fernet
from pathlib import Path
import hashlib
import nvdlib
import os
import requests
import sys
import whois
#========================== Constants ==========================#
TOOL_NAME    = "Hunter's Pocket Tool"
DIVIDER_MENU = "="*len(TOOL_NAME)   
WHOIS_ARRAY  = ["domain_name","registrar","registrar_url",
                "reseller","whois_server","referral_url",
                "updated_date","creation_date","expiration_date",
                "name_servers","emails","dnssec",
                "name","org","address",
                "city","state","registrant_postal_code",
                "country","tech_name","tech_org","admin_name",
                "admin_org"]


#==========================Main Menu==========================#
# Function for producing selection menu up executing script
def menu(x):
    print(                              "\n",
          DIVIDER_MENU,                 "\n",
          TOOL_NAME,                    "\n",
          DIVIDER_MENU,                 "\n",
          "Please Select an Option:",   "\n",
          "[1] Execute WHOIS Lookup",   "\n",
          "[2] Cyptography",            "\n",
          "[3] Vulnerability Scanner"   "\n",
          "[4] EXIT",                   "\n",
          DIVIDER_MENU
          )
    return input(x)

#===========================Sub Menu===========================#
# function for displaying sub-menu when the cyptography tool is selected
def choice_path(selection=int):
    print(' 1. Encrypt','\n',
          '2. Decrypt')
    selection = input('Please select an option: ')
    if(selection == "1" or selection == "2"):
        return selection
    else:
        print("Please input valid entry")
        sys.exit(1)

#=============================DNS=============================#
# Function for performing a whois lookup against a domain
def whois_exe():
    print(" Sample domain: 'example.com'")
    domain = input(" Type in domain you want to run against: ")
    # Pulls domain information from specified domain
    try:
        result = whois.whois(domain)
    # if there is no data pulled then script is terminated and an error message is printed
    except: result = "null", print("\n","Error, Received no response"),sys.exit(1)
    # calls the array constants and goes through each value print everything that is not empty
    for index in WHOIS_ARRAY:
        if result[f"{index}"] == None:
            continue
        else:
            print(f"{index}:",result[f"{index}"])

#=========================Cryptography==========================#

def key_process(file):
    if os.path.isfile(file+".key"):
        print(" Key found")
    else:
        key = Fernet.generate_key()
        print(  "-"*50, '\n'
            " Creating Key:", key.decode(),'\n'
            " For file:",file, '\n')
        # Saves Key
        with open(file+".key", "wb") as key_file:
            key_file.write(key)
    
    # Loads Key
    with open (file+".key", "rb") as key_file:
        loaded_key = key_file.read()
        return loaded_key

# Function for encrypting the users chosen file
def encryption():
    file = input("Please type out local file for encryption: ")
    clean_file = file.removesuffix(".txt")
    # Checks if the file the user input exists, if not ends script
    if os.path.isfile(file):
        print("File found",'\n')
    else:
        print(" Could not locate file")
        sys.exit(1)

    fernet = Fernet(key_process(clean_file))

    with open( file, 'r') as file_contents:
        content = file_contents.read()
    print(" Encryptioning file content:", '\n',
            content)
    encrypted = fernet.encrypt(content.encode())
    clean_file = file.removesuffix(".txt")
    with open(clean_file+".encrypted","wb") as efile:
        efile.write(encrypted)
        print(" Encrypted file name:", clean_file+".encrypted", "\n",
              "Key file name:", clean_file+".key")

# Decrypts the choosen file from user
def decryption():
    file = input(" Please type file to decrypt: ")
    if os.path.isfile(file):
        print("File found",'\n')
    else:
        print(" Could not located file")
        sys.exit(1)
        
     # Loads file that was encrypted
    with open(file,"rb") as pulled_file:
        loaded_file = pulled_file.read()
        print(loaded_file)
        clean_file = file.removesuffix(".encrypted")
        fernet = Fernet(key_process(clean_file))
   
    # Decrypts the encrypted file from directory
    decrypted = fernet.decrypt(loaded_file)
    clean_file = file.removesuffix(".encrypted")
    with open(clean_file+".txt","wb") as pulled_file:
        pulled_file.write(decrypted)
        print(" Decrypted file name:", clean_file+".txt", '\n',
              "File decryption successful!")


#==================Vulnerablility Lookup==================#

def cve_opener():
    vendor = input(" Select a vendor you want to check: ")
    severity   = input(" Specify Severity Level: CRITICAL, HIGH, MEDIUM, LOW: ")
    sev = severity.upper()
    valid = ["CRITICAL","HIGH","MEDIUM","LOW"]
    if (sev in valid):
        print(" Starting scan......")
        try:
            result = nvdlib.searchCVE(keywordSearch=vendor, cvssV3Severity=sev, limit=5)
            cves = list(result)
            return cves
        except: result = None
        print(                                                 '\n',
            "Error, no records found - Please check spelling", '\n',
            "Valid vendor examples: Fortinet, Cisco, Apache.....")
        sys.exit(0)
    else:
        print("Please put in valid entry")
        print('Vendor Name - e.g: (Fortinet, Cisco, Apache) and Severity: CRITICAL, HIGH, MEDIUM, LOW')
        sys.exit(0)

def get_severity(cve) -> str:
    for attr in ("v31severity", "v30severity", "v40severity", "v2severity"):
        sev = getattr(cve, attr, None)
        if sev:
            return sev.upper()
    return "UNKNOWN"

def get_description(cve) -> str:
    for desc in getattr(cve, "descriptions", []):
        if getattr(desc, "lang", "") == "en":
            return desc.value
    if getattr(cve, "descriptions", None):
        return cve.descriptions[0].value
    return "No description available."

def main(cves):
    for cve in cves:
        cve_id = getattr(cve, "id", "N/A")
        cve_severity = get_severity(cve)
        description = get_description(cve)

        print( f" CVE ID:     {cve_id}",     '\n',
               f"Severity:    {cve_severity}",'\n',
               f"Description: {description}", '\n',
                "-" * 60)

def vul_scanner():
    cves = cve_opener()
    print(cves)
    main(cves)

#======================Tool Directory======================#
# Directs the script based on the users input
def inputCheck(input):
    if input == "1":
        whois_exe()
    elif input == "2":
        if(choice_path(int)=="1"):
            encryption()
        else:
            decryption()
    elif input == "3":
        vul_scanner()
    elif input == "4":
        print(" Exiting.....")
        sys.exit(1)
    else:
        print(" try again: Valid inputs: 1, 2, 3 or 4")

inputCheck(menu(" Selection: "));