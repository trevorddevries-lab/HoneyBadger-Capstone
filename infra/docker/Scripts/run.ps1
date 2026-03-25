

Write-Host "============================================================"
Write-Host " _                                        _   "   
Write-Host "| |                                      | |  "  
Write-Host "| |__   ___  _ __   ___ _   _ _ __   ___ | |_ " 
Write-Host "| '_ \ / _ \| '_ \ / _ \ | | | '_ \ / _ \| __|"
Write-Host "| | | | (_) | | | |  __/ |_| | |_) | (_) | |_ "
Write-Host "|_| |_|\___/|_| |_|\___|\__, | .__/ \___/ \__|"
Write-Host "                          __/| |              "
Write-Host "                       |___/ |_|               "
Write-Host " _               _                 "
Write-Host "| |             | |                "
Write-Host "| |__   __ _  __| | __ _  ___ _ __ "
Write-Host "| '_ \\ / _\` |/ _\` |/ _\` |/ _ \\ '__| "
Write-Host "| |_) | (_| | (_| | (_| |  __/ |   "
Write-Host "|_.__/ \__,_|\__,_|\__, |\___|_|   "   
Write-Host "                    __/ |          "
Write-Host "                   |___/           "
Write-Host " " 
Write-Host "============================================================"

Write-Host "-----Starting Honeypot Badger (Beta)-----"
Write-Host "by Trevor Devries and Eric Johnson"
Write-Host "------Version 0.1-----------------"

Write-Host "Starting Honeypot"

docker compose up -d 

Start-Sleep -Seconds 5

Write-Host "Honeypot is running!"
Write-Host "Downloading python libraries"

python3 -m venv venv

# Activate venv (important difference from your bash script)
.\venv\Scripts\Activate.ps1

pip install -r requirements.txt

docker ps