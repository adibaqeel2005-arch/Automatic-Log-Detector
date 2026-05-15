import json

file_name = "restricted_ips.json"

def ip_extractor(function):
    def wrapper():
        func1 = function()
        clean_ips = [func.split("from ")[1] for func in func1]

        return clean_ips
    return wrapper

@ip_extractor
def get_login_attempts():
    return [
        "Login attempt from 192.168.1.1",
        "Login attempt from 10.0.0.5",
        "Login attempt from 172.16.0.10"
    ]

def json_parse(file_name):
    try:
        with open(file_name, "r") as file:
            return json.load(file)
    except:
        print(f"File not found")

def security_audit(extracted_ips, policy_data):
    banned_dict = policy_data
    banned_ips = [ips_ban for ips_ban in banned_dict["blacklist"]]
    for i in range(len(banned_ips)):
        if banned_dict["blacklist"][i]["ip"] in extracted_ips:
            try:
                with open("security_alerts.txt", "a") as file:
                    file.write(f"ALERT: Restricted IP {banned_dict["blacklist"][i]["ip"]} detected! Threat Level: {banned_dict["blacklist"][i]["threat_level"]}\n")
            except:
                print(f"File not found")


security_audit(get_login_attempts(), json_parse(file_name))


