import time

def open_file(file_path):
    try:
        with open(file_path, "r") as file:
            lines = file.readlines()
            print(lines)
            print ("If you see stuff other than this, it worked")
    except Exception as e:
        print("error", e)

def main():
    file_path = "/cowrie-data/log/cowrie.json" # this may or may not be the correct file path
    

if __name__ == "__main__":
    main()