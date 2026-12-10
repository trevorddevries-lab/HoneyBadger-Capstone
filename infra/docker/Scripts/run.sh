#!/bin/bash

echo "============================================================"
echo " _                                        _   "   
echo "| |                                      | |  "  
echo "| |__   ___  _ __   ___ _   _ _ __   ___ | |_ " 
echo "| '_ \ / _ \| '_ \ / _ \ | | | '_ \ / _ \| __|"
echo "| | | | (_) | | | |  __/ |_| | |_) | (_) | |_ "
echo "|_| |_|\___/|_| |_|\___|\__, | .__/ \___/ \__|"
echo "                          __/| |              "
echo "                       |___/ |_|               "
echo " _               _                 "
echo "| |             | |                "
echo "| |__   __ _  __| | __ _  ___ _ __ "
echo "| '_ \\ / _\` |/ _\` |/ _\` |/ _ \\ '__| "
echo "| |_) | (_| | (_| | (_| |  __/ |   "
echo "|_.__/ \__,_|\__,_|\__, |\___|_|   "   
echo "                    __/ |          "
echo "                   |___/           "
echo " " 
echo "============================================================"

echo "-----Starting Honeypot Badger (Full Release)-----"
echo "by Trevor Devries and Eric Johnson"
echo "------Version 1.0-----------------"


echo "Running honeypot..."

docker compose up -d # -d makes the containers run in the background

sleep 5 # wait for container to start

echo "honeypot is running!"


echo "Installing python modules"

# python3 -m venv venv
# python3 -m pip install -r requirements.txt

docker ps

# python3 -m pip install --upgrade pip
# python3 -m pip install -r requirements.txt # installs requests and flask python stuff